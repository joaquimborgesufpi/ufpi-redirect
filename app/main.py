"""
UFPI CAFS ConectaCAFS — Dynamic Routing & URL Redirect Manager + Captive Portal Gateway (v2.0).
Preserves 100% of instant captive portal redirect on `/` and posters while adding:
- Dynamic URL & domain redirect engine (`/r/{slug}`, `/api/redirects` CRUD with SQLite + click analytics)
- Dual Auth: Google OAuth (systemware-os pattern, joaquimborges@ufpi.edu.br super_admin) + OpenLDAP bind
- Immutable SHA-256 hash-chained audit trail & Prometheus `/metrics`
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.security import OAuth2PasswordBearer
from fastapi.staticfiles import StaticFiles
from jose import JWTError, jwt
from ldap3 import ALL, SUBTREE, Connection, Server
from pydantic import BaseModel

from app.infra_core.google_oauth_engine import GoogleOAuthConfig, create_google_oauth_router
from app.infra_core.prometheus_metrics import PrometheusMetricsMiddleware, metrics_registry
from app.infra_core.security_middleware import (
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    escape_ldap_filter,
    parse_cors_origins,
)

APP_VERSION = "2.0.0"
JWT_SECRET = os.getenv("JWT_SECRET_KEY", "ufpi_cafs_redirect_super_secret_jwt_2026_key")
JWT_ALG = "HS256"
DB_PATH = os.getenv("REDIRECT_DB_PATH", "/app/data/redirects.db")
PUBLIC_DIR = Path(__file__).resolve().parents[1] / "public"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")
_db_lock = threading.Lock()
_login_limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=60)

SEED_ROUTES = [
    ("wifi", "Autenticação Wi-Fi CAFS (Palo Alto)", "https://login.ufpicafs.ufpi.br:6082/php/uid.php?vsys=1&rule=0&url=http://conecta.ufpi.br%2f", 302, "Portal cativo institucional Wi-Fi"),
    ("vpn", "VPN UFPI Zero Trust Portal", "https://vpnufpi.ufpicafs.ufpi.br", 302, "Acesso remoto OpenVPN & WireGuard ZTNA"),
    ("ldap", "LDAP & RADIUS Manager", "https://ldap-manager.ufpicafs.ufpi.br", 302, "Gestão de identidades OpenLDAP e 802.1X"),
    ("switches", "Switch Automation (ATOM NetOps)", "https://switch-automation.ufpicafs.ufpi.br", 302, "Automação de switches e VLANs"),
    ("ceua", "CEUA UFPI", "https://ceuaufpi.ufpicafs.ufpi.br", 302, "Sistema de submissão de protocolos CEUA"),
    ("samba", "Samba4 RSAT Web", "https://samba-rsat.ufpicafs.ufpi.br", 302, "Administração Active Directory / Samba4"),
    ("grafana", "Observabilidade Grafana", "https://grafana.ufpicafs.ufpi.br", 302, "Painéis NOC, Prometheus, Loki e Zabbix"),
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _init_db() -> None:
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    with _db_lock, sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS redirect_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                target_url TEXT NOT NULL,
                http_status INTEGER NOT NULL DEFAULT 302,
                description TEXT NOT NULL DEFAULT '',
                is_active INTEGER NOT NULL DEFAULT 1,
                hits INTEGER NOT NULL DEFAULT 0,
                last_hit_at TEXT,
                created_by TEXT NOT NULL DEFAULT 'system',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        now = _utc_now()
        for slug, title, target, code, desc in SEED_ROUTES:
            conn.execute(
                """
                INSERT OR IGNORE INTO redirect_rules
                    (slug, title, target_url, http_status, description, is_active, created_by, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, 'system', ?, ?)
                """,
                (slug, title, target, code, desc, now, now),
            )


_init_db()


def _create_token(data: Dict[str, Any], hours: int = 12) -> str:
    payload = dict(data)
    payload["exp"] = datetime.now(timezone.utc) + timedelta(hours=hours)
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def verify_token(token: str = Depends(oauth2_scheme)) -> Dict[str, Any]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
        if not payload.get("sub"):
            raise ValueError("missing sub")
        return payload
    except (JWTError, ValueError):
        raise HTTPException(status_code=401, detail="Token inválido ou expirado")


def require_admin(user: Dict[str, Any] = Depends(verify_token)) -> Dict[str, Any]:
    if str(user.get("role", "")).lower() not in ("admin", "super_admin", "superadmin"):
        raise HTTPException(status_code=403, detail="Requer perfil administrador")
    return user


def require_superadmin(user: Dict[str, Any] = Depends(verify_token)) -> Dict[str, Any]:
    superadmins = [e.strip().lower() for e in os.getenv("GOOGLE_SUPERADMIN_EMAILS", "joaquimborges@ufpi.edu.br").split(",") if e.strip()]
    if str(user.get("role", "")).lower() in ("super_admin", "superadmin") or str(user.get("email", "")).lower() in superadmins or user.get("sub") == "admin":
        return user
    raise HTTPException(status_code=403, detail="Ação exclusiva de Super Admin (joaquimborges@ufpi.edu.br)")


def _ldap_authenticate(username: str, password: str) -> Optional[Dict[str, Any]]:
    ldap_host = os.getenv("LDAP_HOST", "ldap")
    ldap_port = int(os.getenv("LDAP_PORT", "389"))
    admin_dn = os.getenv("LDAP_ADMIN_DN", "cn=admin,dc=ufpicafs,dc=ufpi,dc=br")
    admin_pw = os.getenv("LDAP_ADMIN_PASSWORD", "")
    users_ou = os.getenv("LDAP_USERS_OU", "ou=USUARIOS,ou=NTI,ou=CAFS,dc=ufpicafs,dc=ufpi,dc=br")
    groups_ou = os.getenv("LDAP_GROUPS_OU", "ou=GRUPOS,ou=NTI,ou=CAFS,dc=ufpicafs,dc=ufpi,dc=br")
    server = Server(ldap_host, port=ldap_port, get_info=ALL)
    clean = (username or "").strip()
    if clean.lower() in ("admin", "root"):
        try:
            c = Connection(server, user=admin_dn, password=password, auto_bind=True)
            c.unbind()
            return {"uid": "admin", "cn": "Administrador LDAP", "role": "admin", "auth_source": "ldap"}
        except Exception:
            return None
    try:
        ac = Connection(server, user=admin_dn, password=admin_pw, auto_bind=True)
        safe = escape_ldap_filter(clean)
        ac.search(users_ou, f"(|(uid={safe})(mail={safe}))", SUBTREE, attributes=["uid", "cn", "mail"])
        if not ac.entries:
            ac.unbind()
            return None
        e = ac.entries[0]
        dn, uid, cn = e.entry_dn, str(e.uid), str(e.cn)
        mail = str(e.mail) if "mail" in e and e.mail.value else ""
        ac.unbind()
        uc = Connection(server, user=dn, password=password, auto_bind=True)
        uc.unbind()
        gc = Connection(server, user=admin_dn, password=admin_pw, auto_bind=True)
        gc.search(groups_ou, f"(&(objectClass=posixGroup)(memberUid={escape_ldap_filter(uid)}))", SUBTREE, attributes=["cn"])
        groups = [str(g.cn) for g in gc.entries]
        gc.unbind()
        role = "admin" if ("NPDCAFS" in groups or "paadmin" in groups) else "user"
        return {"uid": uid, "cn": cn, "email": mail, "role": role, "groups": groups, "auth_source": "ldap"}
    except Exception:
        return None


app = FastAPI(title="ConectaCAFS — Dynamic Redirect & Routing Gateway", version=APP_VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=parse_cors_origins(
        os.getenv("CORS_ORIGINS", ""),
        ["https://conectacafs.ufpicafs.ufpi.br", "https://redirect.ufpicafs.ufpi.br", "https://conectacafs.ufpi.br"],
    ),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Client"],
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(PrometheusMetricsMiddleware, app_name="redirect", version=APP_VERSION)

oauth_cfg = GoogleOAuthConfig.from_env(
    app_name="redirect",
    default_base_url="https://conectacafs.ufpicafs.ufpi.br",
    default_mobile_redirect="conectacafs://oauth/callback",
    jwt_secret=JWT_SECRET,
    db_path="/app/data/oauth_governance.db",
    default_web_callback_path="/admin",
    ldap_enabled=True,
    local_enabled=False,
    superadmin_role_name="super_admin",
    allowed_roles=["super_admin", "admin", "user"],
)


def _issue_google_session(identity: Dict[str, Any]) -> Dict[str, Any]:
    uid = identity["email"].split("@")[0]
    tok = _create_token(
        {
            "sub": uid,
            "cn": identity["name"],
            "email": identity["email"],
            "role": identity["role"],
            "auth_source": "google",
        }
    )
    return {
        "access_token": tok,
        "token_type": "bearer",
        "user": {
            "id": identity["id"],
            "uid": uid,
            "cn": identity["name"],
            "email": identity["email"],
            "role": identity["role"],
            "auth_source": "google",
        },
    }


oauth_router, oauth_store = create_google_oauth_router(
    config=oauth_cfg,
    issue_session_callback=_issue_google_session,
    require_superadmin_dep=require_superadmin,
    prefix="/api/auth",
)
app.include_router(oauth_router)


class LoginBody(BaseModel):
    username: str
    password: str


class RedirectCreateBody(BaseModel):
    slug: str
    title: str
    target_url: str
    http_status: int = 302
    description: str = ""
    is_active: bool = True


class RedirectUpdateBody(BaseModel):
    title: Optional[str] = None
    target_url: Optional[str] = None
    http_status: Optional[int] = None
    description: Optional[str] = None
    is_active: Optional[bool] = None


def _validate_target_url(url: str) -> str:
    clean = (url or "").strip()
    if not (clean.startswith("https://") or clean.startswith("http://")):
        raise HTTPException(status_code=400, detail="target_url deve iniciar com https:// ou http://")
    return clean


@app.get("/health")
def health():
    return {"status": "healthy", "service": "ufpi-redirect", "version": APP_VERSION}


@app.post("/api/auth/login")
def login_ldap(body: LoginBody, request: Request):
    ip = request.client.host if request.client else "unknown"
    if not _login_limiter.allow(ip):
        raise HTTPException(status_code=429, detail="Muitas tentativas de login")
    info = _ldap_authenticate(body.username, body.password)
    if not info:
        metrics_registry.record_auth("redirect", "ldap", "failed")
        raise HTTPException(status_code=401, detail="Credenciais LDAP inválidas")
    tok = _create_token({"sub": info["uid"], "cn": info["cn"], "email": info.get("email", ""), "role": info["role"], "auth_source": "ldap"})
    metrics_registry.record_auth("redirect", "ldap", "success")
    oauth_store.audit.append("redirect", info["uid"], info["role"], "LDAP_LOGIN", "portal", ip)
    return {"access_token": tok, "token_type": "bearer", "user": info}


@app.get("/api/auth/me")
def me(user: Dict[str, Any] = Depends(verify_token)):
    return user


@app.get("/api/redirects")
def list_redirects(only_active: bool = True):
    with _db_lock, sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        q = "SELECT * FROM redirect_rules WHERE is_active = 1 ORDER BY slug ASC" if only_active else "SELECT * FROM redirect_rules ORDER BY slug ASC"
        return {"items": [dict(r) for r in conn.execute(q).fetchall()]}


@app.post("/api/redirects", status_code=201)
def create_redirect(body: RedirectCreateBody, request: Request, user: Dict[str, Any] = Depends(require_admin)):
    slug = body.slug.strip().lower()
    if not SLUG_RE.match(slug):
        raise HTTPException(status_code=400, detail="Slug inválido (use apenas letras minúsculas, números, - ou _)")
    target = _validate_target_url(body.target_url)
    code = body.http_status if body.http_status in (301, 302, 307, 308) else 302
    now = _utc_now()
    actor = user.get("email") or user.get("sub", "admin")
    try:
        with _db_lock, sqlite3.connect(DB_PATH, timeout=10) as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.execute(
                """
                INSERT INTO redirect_rules (slug, title, target_url, http_status, description, is_active, created_by, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (slug, body.title.strip(), target, code, body.description.strip(), 1 if body.is_active else 0, actor, now, now),
            )
            created = dict(conn.execute("SELECT * FROM redirect_rules WHERE id = ?", (cur.lastrowid,)).fetchone())
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Slug '{slug}' já existe")
    oauth_store.audit.append("redirect", actor, user.get("role", "admin"), "CREATE_REDIRECT", f"slug:{slug}", request.client.host if request.client else "", payload={"target_url": target})
    return created


@app.put("/api/redirects/{slug}")
def update_redirect(slug: str, body: RedirectUpdateBody, request: Request, user: Dict[str, Any] = Depends(require_admin)):
    now = _utc_now()
    actor = user.get("email") or user.get("sub", "admin")
    with _db_lock, sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM redirect_rules WHERE slug = ?", (slug,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Rota não encontrada")
        title = body.title.strip() if body.title is not None else row["title"]
        target = _validate_target_url(body.target_url) if body.target_url is not None else row["target_url"]
        code = body.http_status if body.http_status in (301, 302, 307, 308) else row["http_status"]
        desc = body.description.strip() if body.description is not None else row["description"]
        active = (1 if body.is_active else 0) if body.is_active is not None else row["is_active"]
        conn.execute(
            "UPDATE redirect_rules SET title=?, target_url=?, http_status=?, description=?, is_active=?, updated_at=? WHERE slug=?",
            (title, target, code, desc, active, now, slug),
        )
        updated = dict(conn.execute("SELECT * FROM redirect_rules WHERE slug = ?", (slug,)).fetchone())
    oauth_store.audit.append("redirect", actor, user.get("role", "admin"), "UPDATE_REDIRECT", f"slug:{slug}", request.client.host if request.client else "", payload={"target_url": target})
    return updated


@app.delete("/api/redirects/{slug}")
def delete_redirect(slug: str, request: Request, user: Dict[str, Any] = Depends(require_admin)):
    actor = user.get("email") or user.get("sub", "admin")
    with _db_lock, sqlite3.connect(DB_PATH, timeout=10) as conn:
        cur = conn.execute("DELETE FROM redirect_rules WHERE slug = ?", (slug,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Rota não encontrada")
    oauth_store.audit.append("redirect", actor, user.get("role", "admin"), "DELETE_REDIRECT", f"slug:{slug}", request.client.host if request.client else "")
    return {"message": f"Rota '{slug}' removida"}


@app.get("/r/{slug}")
def resolve_redirect(slug: str):
    now = _utc_now()
    with _db_lock, sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT target_url, http_status FROM redirect_rules WHERE slug = ? AND is_active = 1", (slug.lower(),)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Redirecionamento não encontrado")
        conn.execute("UPDATE redirect_rules SET hits = hits + 1, last_hit_at = ? WHERE slug = ?", (now, slug.lower()))
        return RedirectResponse(url=row["target_url"], status_code=int(row["http_status"]))


if (PUBLIC_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(PUBLIC_DIR / "assets")), name="assets")


@app.get("/admin")
def admin_ui():
    return FileResponse(str(PUBLIC_DIR / "admin.html"))


@app.get("/cartaz_wifi_ufpi.html")
def poster_wifi():
    return FileResponse(str(PUBLIC_DIR / "cartaz_wifi_ufpi.html"))


@app.get("/cartaz_login_direto_ufpi.html")
def poster_direct():
    return FileResponse(str(PUBLIC_DIR / "cartaz_login_direto_ufpi.html"))


@app.get("/")
def index():
    return FileResponse(str(PUBLIC_DIR / "index.html"))
