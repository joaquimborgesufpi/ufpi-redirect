"""
Unified Google OAuth 2.0 + Governance + Immutable Audit Engine following systemware-os architecture.

Implements:
1. Server-side OAuth2 Authorization Code flow:
   - GET  /api/auth/oauth/providers
   - GET  /api/auth/oauth/google/start?client=web|mobile&redirect=0|1&intent=staff|user&requested_role=...
   - GET  /api/auth/oauth/google/callback  -> 60s HMAC single-use exchange code redirect
   - POST /api/auth/oauth/exchange         -> anti-replay consumption -> app session token
2. Direct Native Google ID Token flow (Android/iOS/Web GIS):
   - POST /api/auth/google { id_token | credential | token, role?, intent? }
   - Verifies via https://oauth2.googleapis.com/tokeninfo?id_token=... (iss, exp, aud, email_verified, sub)
3. Governance & RBAC (systemware-os model):
   - Platform owner / Super Admin: joaquimborges@ufpi.edu.br (configurable via GOOGLE_SUPERADMIN_EMAILS)
   - Auto-elevates superadmin on first/subsequent Google login (status=active, is_approved=1)
   - Auto-consumes active invitations matching verified Google email
   - Staff/operator requests enter pending_approval (403 APPROVAL_PENDING) until 1-click approval
   - Preserves ALL existing LDAP/AD/local login routes untouched!
4. Immutable Append-Only Audit Log:
   - SQLite WAL DB with SHA-256 hash chain (prev_hash -> entry_hash) + DB triggers blocking UPDATE/DELETE.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
    from fastapi.responses import JSONResponse, RedirectResponse
    from pydantic import BaseModel
except ImportError:  # pragma: no cover - domain core works standalone in pure Python tests
    APIRouter = Any  # type: ignore
    Depends = Query = Request = HTTPException = status = JSONResponse = RedirectResponse = None  # type: ignore

    class BaseModel:  # type: ignore
        pass

from .prometheus_metrics import metrics_registry
from .security_middleware import SlidingWindowRateLimiter

_JWT_3PART_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_VALID_ISSUERS = {"accounts.google.com", "https://accounts.google.com"}
_DEFAULT_SUPERADMIN = "joaquimborges@ufpi.edu.br"


class OAuthDomainError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 403):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


class EphemeralSigner:
    """Matches systemware-os Signer.php: base64url(json + exp + nonce) + '.' + hmac_sha256[:32]."""

    def __init__(self, secret: str):
        if not secret or len(secret) < 16:
            raise ValueError("EphemeralSigner secret must be at least 16 characters")
        self._secret = secret.encode("utf-8")

    def sign(self, payload: Dict[str, Any], ttl_seconds: int = 600) -> str:
        body = dict(payload)
        body["exp"] = int(time.time()) + int(ttl_seconds)
        body["nonce"] = secrets.token_hex(6)
        encoded = _b64url_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        sig = hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        return f"{encoded}.{sig}"

    def verify(self, token: str) -> Dict[str, Any]:
        if not token or "." not in token:
            raise OAuthDomainError("OAUTH_INVALID_TOKEN", "Token assinado inválido", 401)
        encoded, sig = token.rsplit(".", 1)
        expected = hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            raise OAuthDomainError("OAUTH_INVALID_SIGNATURE", "Assinatura OAuth inválida", 401)
        try:
            data = json.loads(_b64url_decode(encoded).decode("utf-8"))
        except Exception as exc:
            raise OAuthDomainError("OAUTH_MALFORMED_TOKEN", "Payload OAuth corrompido", 401) from exc
        if int(data.get("exp", 0)) < int(time.time()):
            raise OAuthDomainError("OAUTH_EXPIRED_TOKEN", "Código ou estado OAuth expirado", 401)
        return data


@dataclass
class GoogleOAuthConfig:
    app_name: str
    public_base_url: str
    mobile_redirect_uri: str
    jwt_secret: str
    db_path: str = "/app/data/oauth_governance.db"
    google_client_id: str = ""
    google_client_secret: str = ""
    allowed_client_ids: List[str] = field(default_factory=list)
    superadmin_emails: List[str] = field(default_factory=lambda: [_DEFAULT_SUPERADMIN])
    allowed_domains: List[str] = field(default_factory=list)
    default_web_callback_path: str = "/"
    ldap_enabled: bool = True
    local_enabled: bool = True
    require_approval_for_new_users: bool = True
    default_role_on_auto_approve: str = "monitor"
    superadmin_role_name: str = "super_admin"
    allowed_roles: List[str] = field(
        default_factory=lambda: ["super_admin", "admin", "operator", "monitor", "visitor"]
    )

    @classmethod
    def from_env(
        cls,
        app_name: str,
        default_base_url: str,
        default_mobile_redirect: str,
        jwt_secret: str,
        db_path: str = "/app/data/oauth_governance.db",
        default_web_callback_path: str = "/",
        ldap_enabled: bool = True,
        local_enabled: bool = True,
        require_approval_for_new_users: bool = True,
        default_role_on_auto_approve: str = "monitor",
        superadmin_role_name: str = "super_admin",
        allowed_roles: Optional[List[str]] = None,
    ) -> "GoogleOAuthConfig":
        client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
        client_secret = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
        android_cid = os.getenv("GOOGLE_ANDROID_CLIENT_ID", "").strip()
        extra_cids = [
            c.strip() for c in os.getenv("GOOGLE_ALLOWED_CLIENT_IDS", "").split(",") if c.strip()
        ]
        all_cids = []
        for cid in [client_id, android_cid, *extra_cids]:
            if cid and cid not in all_cids:
                all_cids.append(cid)

        superadmins_raw = os.getenv("GOOGLE_SUPERADMIN_EMAILS", _DEFAULT_SUPERADMIN)
        superadmins = [e.strip().lower() for e in superadmins_raw.split(",") if e.strip()]
        if _DEFAULT_SUPERADMIN not in superadmins:
            superadmins.insert(0, _DEFAULT_SUPERADMIN)

        domains = [d.strip().lower() for d in os.getenv("GOOGLE_ALLOWED_DOMAINS", "").split(",") if d.strip()]
        return cls(
            app_name=app_name,
            public_base_url=os.getenv("APP_PUBLIC_URL", default_base_url).rstrip("/"),
            mobile_redirect_uri=os.getenv("OAUTH_MOBILE_REDIRECT", default_mobile_redirect).strip(),
            jwt_secret=jwt_secret,
            db_path=os.getenv("OAUTH_GOVERNANCE_DB_PATH", db_path),
            google_client_id=client_id,
            google_client_secret=client_secret,
            allowed_client_ids=all_cids,
            superadmin_emails=superadmins,
            allowed_domains=domains,
            default_web_callback_path=default_web_callback_path,
            ldap_enabled=ldap_enabled,
            local_enabled=local_enabled,
            require_approval_for_new_users=require_approval_for_new_users,
            default_role_on_auto_approve=default_role_on_auto_approve,
            superadmin_role_name=superadmin_role_name,
            allowed_roles=allowed_roles or ["super_admin", "admin", "operator", "monitor", "visitor"],
        )

    @property
    def callback_url(self) -> str:
        return f"{self.public_base_url}/api/auth/oauth/google/callback"


class GoogleIdTokenVerifier:
    """Verifies Google ID tokens via oauth2.googleapis.com/tokeninfo (systemware-os contract)."""

    def __init__(
        self,
        allowed_audiences: List[str],
        http_get_json: Optional[Callable[[str], Dict[str, Any]]] = None,
    ):
        self.allowed_audiences = [a for a in allowed_audiences if a]
        self._http_get_json = http_get_json or self._default_get_json

    @staticmethod
    def _default_get_json(url: str) -> Dict[str, Any]:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "UFPI-InfraClaus/2.0"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise OAuthDomainError("GOOGLE_TOKEN_INVALID", f"Google rejeitou o ID Token (HTTP {exc.code})", 401) from exc
        except Exception as exc:
            raise OAuthDomainError("GOOGLE_VERIFY_UNAVAILABLE", "Não foi possível validar o token com o Google", 502) from exc

    def verify(self, id_token: str) -> Dict[str, Any]:
        token = (id_token or "").strip()
        if not token or not _JWT_3PART_RE.match(token):
            raise OAuthDomainError("GOOGLE_TOKEN_MALFORMED", "ID Token Google em formato inválido", 400)
        url = f"https://oauth2.googleapis.com/tokeninfo?{urllib.parse.urlencode({'id_token': token})}"
        claims = self._http_get_json(url)
        return self.assess_claims(claims)

    def assess_claims(self, claims: Dict[str, Any]) -> Dict[str, Any]:
        iss = str(claims.get("iss", ""))
        if iss not in _VALID_ISSUERS:
            raise OAuthDomainError("GOOGLE_INVALID_ISSUER", "Emissor do token Google inválido", 401)

        try:
            exp = int(claims.get("exp", 0))
        except (TypeError, ValueError) as exc:
            raise OAuthDomainError("GOOGLE_INVALID_EXP", "Expiração do token Google inválida", 401) from exc
        if exp + 60 < int(time.time()):
            raise OAuthDomainError("GOOGLE_TOKEN_EXPIRED", "ID Token Google expirado", 401)

        aud = str(claims.get("aud", ""))
        if not self.allowed_audiences:
            raise OAuthDomainError(
                "GOOGLE_NOT_CONFIGURED",
                "GOOGLE_CLIENT_ID não configurado no ambiente do servidor",
                503,
            )
        if aud not in self.allowed_audiences:
            raise OAuthDomainError("GOOGLE_AUDIENCE_MISMATCH", "Client ID (aud) não autorizado para este aplicativo", 401)

        email = str(claims.get("email", "")).strip().lower()
        sub = str(claims.get("sub", "")).strip()
        verified = claims.get("email_verified") in (True, 1, "1", "true", "True")
        if not email or "@" not in email or not sub:
            raise OAuthDomainError("GOOGLE_CLAIMS_INCOMPLETE", "Token Google sem email ou identificador sub", 401)
        if not verified:
            raise OAuthDomainError("GOOGLE_EMAIL_UNVERIFIED", "E-mail da conta Google não verificado", 403)

        return {
            "sub": sub,
            "email": email,
            "email_verified": True,
            "name": str(claims.get("name") or email.split("@")[0]).strip(),
            "picture": str(claims.get("picture") or "").strip(),
            "hd": str(claims.get("hd") or "").strip().lower(),
        }


class ImmutableAuditStore:
    """Append-only SHA-256 hash-chained audit trail with SQLite immutability triggers."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS immutable_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    ip_address TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
                BEFORE UPDATE ON immutable_audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'Audit log is immutable: UPDATE forbidden');
                END;
                CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
                BEFORE DELETE ON immutable_audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'Audit log is immutable: DELETE forbidden');
                END;
                """
            )

    @staticmethod
    def _compute_hash(
        timestamp: str,
        app_name: str,
        actor: str,
        actor_role: str,
        action: str,
        resource: str,
        ip_address: str,
        payload_json: str,
        prev_hash: str,
    ) -> str:
        material = "|".join([timestamp, app_name, actor, actor_role, action, resource, ip_address, payload_json, prev_hash])
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def append(
        self,
        app_name: str,
        actor: str,
        actor_role: str,
        action: str,
        resource: str,
        ip_address: str = "",
        user_agent: str = "",
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ts = _utc_now()
        payload_json = json.dumps(payload or {}, ensure_ascii=False, sort_keys=True, default=str)
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT entry_hash FROM immutable_audit_logs ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else "GENESIS"
            entry_hash = self._compute_hash(ts, app_name, actor, actor_role, action, resource, ip_address, payload_json, prev_hash)
            cur = conn.execute(
                """
                INSERT INTO immutable_audit_logs
                    (timestamp, app_name, actor, actor_role, action, resource, ip_address, user_agent, payload_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, app_name, actor, actor_role, action, resource, ip_address, user_agent[:240], payload_json, prev_hash, entry_hash),
            )
            return {
                "id": cur.lastrowid,
                "timestamp": ts,
                "app_name": app_name,
                "actor": actor,
                "actor_role": actor_role,
                "action": action,
                "resource": resource,
                "ip_address": ip_address,
                "payload": payload or {},
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }

    def list_entries(self, limit: int = 100) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM immutable_audit_logs ORDER BY id DESC LIMIT ?", (safe_limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["payload"] = json.loads(d.pop("payload_json"))
                except Exception:
                    d["payload"] = {}
                out.append(d)
            return out

    def verify_chain(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM immutable_audit_logs ORDER BY id ASC").fetchall()
        prev = "GENESIS"
        checked = 0
        for r in rows:
            expected = self._compute_hash(
                r["timestamp"],
                r["app_name"],
                r["actor"],
                r["actor_role"],
                r["action"],
                r["resource"],
                r["ip_address"],
                r["payload_json"],
                prev,
            )
            if r["prev_hash"] != prev or not hmac.compare_digest(r["entry_hash"], expected):
                return {"valid": False, "checked": checked, "broken_id": r["id"]}
            prev = r["entry_hash"]
            checked += 1
        return {"valid": True, "checked": checked, "head_hash": prev}


class GoogleOAuthStore:
    """SQLite persistence for Google OAuth identities, approval queue, invitations, and single-use exchange codes."""

    def __init__(self, config: GoogleOAuthConfig):
        self.config = config
        self.audit = ImmutableAuditStore(config.db_path)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.config.db_path, timeout=15, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS oauth_identities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL DEFAULT 'google',
                    provider_sub TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    picture TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL,
                    requested_role TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending_approval',
                    is_approved INTEGER NOT NULL DEFAULT 0,
                    session_version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_login_at TEXT,
                    UNIQUE(provider, provider_sub)
                );
                CREATE TABLE IF NOT EXISTS oauth_invitations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL,
                    role TEXT NOT NULL,
                    invited_by TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    accepted_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_consumed_codes (
                    code_hash TEXT PRIMARY KEY,
                    used_at TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                """
            )

    def is_platform_owner(self, email: str) -> bool:
        return (email or "").strip().lower() in self.config.superadmin_emails

    def consume_exchange_code(self, code: str) -> None:
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM oauth_consumed_codes WHERE expires_at < ?", (now - 300,))
            existing = conn.execute(
                "SELECT 1 FROM oauth_consumed_codes WHERE code_hash = ?", (code_hash,)
            ).fetchone()
            if existing:
                raise OAuthDomainError("OAUTH_CODE_USED", "Código OAuth já foi utilizado", 401)
            conn.execute(
                "INSERT INTO oauth_consumed_codes (code_hash, used_at, expires_at) VALUES (?, ?, ?)",
                (code_hash, _utc_now(), now + 120),
            )

    def resolve_or_create_google_user(
        self,
        profile: Dict[str, Any],
        requested_role: Optional[str] = None,
        intent: str = "staff",
        ip_address: str = "",
        user_agent: str = "",
    ) -> Dict[str, Any]:
        email = profile["email"].strip().lower()
        sub = profile["sub"].strip()
        name = profile.get("name") or email.split("@")[0]
        picture = profile.get("picture") or ""
        now = _utc_now()

        if self.config.allowed_domains and not self.is_platform_owner(email):
            domain = email.split("@")[-1]
            if domain not in self.config.allowed_domains:
                raise OAuthDomainError(
                    "GOOGLE_DOMAIN_FORBIDDEN",
                    f"Domínio @{domain} não autorizado para acesso institucional",
                    403,
                )

        req_role = (requested_role or self.config.default_role_on_auto_approve).strip()
        if req_role not in self.config.allowed_roles:
            req_role = self.config.default_role_on_auto_approve

        audit_event: Optional[Tuple[str, str, str, Dict[str, Any]]] = None
        resolved: Optional[Dict[str, Any]] = None
        pending_error: Optional[OAuthDomainError] = None

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_identities WHERE (provider = 'google' AND provider_sub = ?) OR LOWER(email) = LOWER(?)",
                (sub, email),
            ).fetchone()

            if self.is_platform_owner(email):
                if row:
                    conn.execute(
                        """
                        UPDATE oauth_identities
                        SET provider_sub = ?, name = ?, picture = ?, role = ?, status = 'active',
                            is_approved = 1, updated_at = ?, last_login_at = ?
                        WHERE id = ?
                        """,
                        (sub, name, picture, self.config.superadmin_role_name, now, now, row["id"]),
                    )
                    user_id = row["id"]
                else:
                    cur = conn.execute(
                        """
                        INSERT INTO oauth_identities
                            (provider, provider_sub, email, name, picture, role, requested_role, status, is_approved, session_version, created_at, updated_at, last_login_at)
                        VALUES ('google', ?, ?, ?, ?, ?, ?, 'active', 1, 1, ?, ?, ?)
                        """,
                        (sub, email, name, picture, self.config.superadmin_role_name, self.config.superadmin_role_name, now, now, now),
                    )
                    user_id = cur.lastrowid
                resolved = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone())
                audit_event = (self.config.superadmin_role_name, "GOOGLE_SUPERADMIN_LOGIN", "oauth", {"sub": sub})

            else:
                # Check active invitation (RN03)
                invite = conn.execute(
                    """
                    SELECT * FROM oauth_invitations
                    WHERE LOWER(email) = LOWER(?) AND accepted_at IS NULL AND expires_at > ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (email, now),
                ).fetchone()

                if invite and invite["role"] != self.config.superadmin_role_name:
                    invited_role = invite["role"]
                    if row:
                        conn.execute(
                            """
                            UPDATE oauth_identities
                            SET provider_sub = ?, name = ?, picture = ?, role = ?, status = 'active',
                                is_approved = 1, updated_at = ?, last_login_at = ?
                            WHERE id = ?
                            """,
                            (sub, name, picture, invited_role, now, now, row["id"]),
                        )
                        user_id = row["id"]
                    else:
                        cur = conn.execute(
                            """
                            INSERT INTO oauth_identities
                                (provider, provider_sub, email, name, picture, role, requested_role, status, is_approved, session_version, created_at, updated_at, last_login_at)
                            VALUES ('google', ?, ?, ?, ?, ?, ?, 'active', 1, 1, ?, ?, ?)
                            """,
                            (sub, email, name, picture, invited_role, invited_role, now, now, now),
                        )
                        user_id = cur.lastrowid
                    conn.execute("UPDATE oauth_invitations SET accepted_at = ? WHERE id = ?", (now, invite["id"]))
                    resolved = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone())
                    audit_event = (invited_role, "GOOGLE_INVITE_ACCEPTED", "oauth", {"invite_id": invite["id"]})

                elif row:
                    user_dict = dict(row)
                    if user_dict["status"] == "rejected":
                        pending_error = OAuthDomainError("APPROVAL_REJECTED", "Solicitação de acesso recusada pelo Super Admin", 403)
                    elif user_dict["status"] == "blocked":
                        pending_error = OAuthDomainError("ACCOUNT_BLOCKED", "Conta bloqueada pela administração", 403)
                    elif user_dict["status"] == "pending_approval" or not user_dict["is_approved"]:
                        pending_error = OAuthDomainError(
                            "APPROVAL_PENDING",
                            "Sua conta Google aguarda aprovação do Super Admin (joaquimborges@ufpi.edu.br)",
                            403,
                        )
                    else:
                        conn.execute(
                            "UPDATE oauth_identities SET provider_sub = ?, name = ?, picture = ?, updated_at = ?, last_login_at = ? WHERE id = ?",
                            (sub, name, picture, now, now, row["id"]),
                        )
                        resolved = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (row["id"],)).fetchone())
                        audit_event = (resolved["role"], "GOOGLE_LOGIN_SUCCESS", "oauth", {"sub": sub})

                elif self.config.require_approval_for_new_users and intent != "auto":
                    conn.execute(
                        """
                        INSERT INTO oauth_identities
                            (provider, provider_sub, email, name, picture, role, requested_role, status, is_approved, session_version, created_at, updated_at)
                        VALUES ('google', ?, ?, ?, ?, ?, ?, 'pending_approval', 0, 1, ?, ?)
                        """,
                        (sub, email, name, picture, req_role, req_role, now, now),
                    )
                    audit_event = (req_role, "GOOGLE_APPROVAL_REQUESTED", "oauth", {"requested_role": req_role})
                    pending_error = OAuthDomainError(
                        "APPROVAL_PENDING",
                        "Solicitação registrada! Aguarde a aprovação do Super Admin (joaquimborges@ufpi.edu.br).",
                        403,
                    )
                else:
                    cur = conn.execute(
                        """
                        INSERT INTO oauth_identities
                            (provider, provider_sub, email, name, picture, role, requested_role, status, is_approved, session_version, created_at, updated_at, last_login_at)
                        VALUES ('google', ?, ?, ?, ?, ?, ?, 'active', 1, 1, ?, ?, ?)
                        """,
                        (sub, email, name, picture, req_role, req_role, now, now, now),
                    )
                    resolved = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (cur.lastrowid,)).fetchone())
                    audit_event = (resolved["role"], "GOOGLE_AUTO_REGISTERED", "oauth", {"sub": sub})

        if audit_event:
            role_a, action_a, res_a, pay_a = audit_event
            self.audit.append(self.config.app_name, email, role_a, action_a, res_a, ip_address, user_agent, pay_a)
        if pending_error:
            raise pending_error
        return resolved  # type: ignore[return-value]

    def get_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def get_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM oauth_identities WHERE LOWER(email) = LOWER(?)", (email,)).fetchone()
            return dict(row) if row else None

    def list_users(self, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if status_filter:
                rows = conn.execute(
                    "SELECT * FROM oauth_identities WHERE status = ? ORDER BY created_at DESC", (status_filter,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM oauth_identities ORDER BY created_at DESC").fetchall()
            return [dict(r) for r in rows]

    def approve_user(self, user_id: int, actor: str, role: Optional[str] = None, ip: str = "") -> Dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise OAuthDomainError("USER_NOT_FOUND", "Usuário OAuth não encontrado", 404)
            new_role = role or row["requested_role"] or row["role"]
            if new_role not in self.config.allowed_roles:
                raise OAuthDomainError("INVALID_ROLE", f"Papel '{new_role}' inválido", 400)
            conn.execute(
                """
                UPDATE oauth_identities
                SET role = ?, status = 'active', is_approved = 1, session_version = session_version + 1, updated_at = ?
                WHERE id = ?
                """,
                (new_role, now, user_id),
            )
            updated = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone())
        self.audit.append(
            self.config.app_name, actor, self.config.superadmin_role_name,
            "OAUTH_USER_APPROVED", f"oauth_user:{user_id}", ip, "", {"email": updated["email"], "role": new_role}
        )
        return updated

    def reject_user(self, user_id: int, actor: str, ip: str = "") -> Dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise OAuthDomainError("USER_NOT_FOUND", "Usuário OAuth não encontrado", 404)
            if self.is_platform_owner(row["email"]):
                raise OAuthDomainError("CANNOT_MODIFY_OWNER", "Não é possível rejeitar o Super Admin principal", 403)
            conn.execute(
                """
                UPDATE oauth_identities
                SET status = 'rejected', is_approved = 0, session_version = session_version + 1, updated_at = ?
                WHERE id = ?
                """,
                (now, user_id),
            )
            updated = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone())
        self.audit.append(
            self.config.app_name, actor, self.config.superadmin_role_name,
            "OAUTH_USER_REJECTED", f"oauth_user:{user_id}", ip, "", {"email": updated["email"]}
        )
        return updated

    def update_role(self, user_id: int, new_role: str, actor: str, ip: str = "") -> Dict[str, Any]:
        if new_role not in self.config.allowed_roles:
            raise OAuthDomainError("INVALID_ROLE", f"Papel '{new_role}' inválido", 400)
        now = _utc_now()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise OAuthDomainError("USER_NOT_FOUND", "Usuário OAuth não encontrado", 404)
            if self.is_platform_owner(row["email"]) and new_role != self.config.superadmin_role_name:
                raise OAuthDomainError("CANNOT_DEMOTE_OWNER", "Não é possível rebaixar o Super Admin principal", 403)
            conn.execute(
                "UPDATE oauth_identities SET role = ?, session_version = session_version + 1, updated_at = ? WHERE id = ?",
                (new_role, now, user_id),
            )
            updated = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone())
        self.audit.append(
            self.config.app_name, actor, self.config.superadmin_role_name,
            "OAUTH_ROLE_UPDATED", f"oauth_user:{user_id}", ip, "", {"email": updated["email"], "role": new_role}
        )
        return updated

    def revoke_sessions(self, user_id: int, actor: str, block: bool = False, ip: str = "") -> Dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise OAuthDomainError("USER_NOT_FOUND", "Usuário OAuth não encontrado", 404)
            if block and self.is_platform_owner(row["email"]):
                raise OAuthDomainError("CANNOT_BLOCK_OWNER", "Não é possível bloquear o Super Admin principal", 403)
            new_status = "blocked" if block else row["status"]
            conn.execute(
                "UPDATE oauth_identities SET status = ?, session_version = session_version + 1, updated_at = ? WHERE id = ?",
                (new_status, now, user_id),
            )
            updated = dict(conn.execute("SELECT * FROM oauth_identities WHERE id = ?", (user_id,)).fetchone())
        self.audit.append(
            self.config.app_name, actor, self.config.superadmin_role_name,
            "OAUTH_SESSION_REVOKED", f"oauth_user:{user_id}", ip, "", {"email": updated["email"], "blocked": block}
        )
        return updated

    def create_invitation(self, email: str, role: str, invited_by: str, ttl_hours: int = 72, ip: str = "") -> Dict[str, Any]:
        clean_email = (email or "").strip().lower()
        if not clean_email or "@" not in clean_email:
            raise OAuthDomainError("INVALID_EMAIL", "E-mail inválido para convite", 400)
        if role not in self.config.allowed_roles or role == self.config.superadmin_role_name:
            raise OAuthDomainError("INVALID_ROLE", "Papel inválido para convite", 400)
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(hours=max(1, min(ttl_hours, 720)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        created = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO oauth_invitations (email, role, invited_by, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                (clean_email, role, invited_by, expires, created),
            )
            inv = dict(conn.execute("SELECT * FROM oauth_invitations WHERE id = ?", (cur.lastrowid,)).fetchone())
        self.audit.append(
            self.config.app_name, invited_by, self.config.superadmin_role_name,
            "OAUTH_INVITATION_CREATED", f"invitation:{inv['id']}", ip, "", {"email": clean_email, "role": role}
        )
        return inv

    def list_invitations(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM oauth_invitations ORDER BY id DESC LIMIT 200").fetchall()
            return [dict(r) for r in rows]


class GoogleIdTokenBody(BaseModel):
    id_token: Optional[str] = None
    credential: Optional[str] = None
    token: Optional[str] = None
    role: Optional[str] = None
    intent: Optional[str] = "staff"


class OAuthExchangeBody(BaseModel):
    code: str


class ApproveBody(BaseModel):
    role: Optional[str] = None


class RoleUpdateBody(BaseModel):
    role: str


class RevokeBody(BaseModel):
    block: bool = False


class InvitationCreateBody(BaseModel):
    email: str
    role: str
    ttl_hours: int = 72


def _exchange_code_with_google(code: str, config: GoogleOAuthConfig) -> Dict[str, Any]:
    if not config.google_client_id or not config.google_client_secret:
        raise OAuthDomainError("GOOGLE_NOT_CONFIGURED", "GOOGLE_CLIENT_ID/SECRET não configurados", 503)

    body = urllib.parse.urlencode(
        {
            "code": code,
            "client_id": config.google_client_id,
            "client_secret": config.google_client_secret,
            "redirect_uri": config.callback_url,
            "grant_type": "authorization_code",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            tok_data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        raise OAuthDomainError("GOOGLE_TOKEN_EXCHANGE_FAILED", "Falha ao trocar authorization code no Google", 502) from exc

    access_token = tok_data.get("access_token")
    if not access_token:
        raise OAuthDomainError("GOOGLE_NO_ACCESS_TOKEN", "Google não retornou access_token", 502)

    u_req = urllib.request.Request(
        "https://openidconnect.googleapis.com/userinfo",
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(u_req, timeout=10) as resp:
            info = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        raise OAuthDomainError("GOOGLE_USERINFO_FAILED", "Falha ao consultar perfil Google userinfo", 502) from exc

    email = str(info.get("email", "")).strip().lower()
    sub = str(info.get("sub", "")).strip()
    verified = info.get("email_verified") in (True, 1, "1", "true", "True")
    if not email or not sub or not verified:
        raise OAuthDomainError("GOOGLE_EMAIL_UNVERIFIED", "Conta Google sem e-mail verificado", 403)
    return {
        "sub": sub,
        "email": email,
        "email_verified": True,
        "name": str(info.get("name") or email.split("@")[0]).strip(),
        "picture": str(info.get("picture") or "").strip(),
        "hd": str(info.get("hd") or "").strip().lower(),
    }


def create_google_oauth_router(
    config: GoogleOAuthConfig,
    issue_session_callback: Callable[[Dict[str, Any]], Dict[str, Any]],
    require_superadmin_dep: Callable[..., Any],
    prefix: str = "/api/auth",
    verifier: Optional[GoogleIdTokenVerifier] = None,
    code_exchange_fn: Optional[Callable[[str, GoogleOAuthConfig], Dict[str, Any]]] = None,
) -> Tuple[APIRouter, GoogleOAuthStore]:
    """
    Build a drop-in FastAPI router implementing the full systemware-os Google OAuth & governance contract.
    Preserves all existing /api/auth/login (LDAP/AD/Local) endpoints in the host app.
    """
    store = GoogleOAuthStore(config)
    signer = EphemeralSigner(config.jwt_secret)
    id_verifier = verifier or GoogleIdTokenVerifier(config.allowed_client_ids)
    exchange_fn = code_exchange_fn or _exchange_code_with_google
    limiter = SlidingWindowRateLimiter(max_requests=25, window_seconds=60)
    router = APIRouter(prefix=prefix, tags=["google-oauth"])

    def _client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def _check_rate_limit(request: Request, bucket: str) -> None:
        if not limiter.allow(f"{bucket}:{_client_ip(request)}"):
            raise HTTPException(status_code=429, detail={"code": "RATE_LIMITED", "message": "Muitas tentativas. Aguarde 1 minuto."})

    def _actor_email(admin_obj: Any) -> str:
        if isinstance(admin_obj, dict):
            return str(admin_obj.get("email") or admin_obj.get("username") or admin_obj.get("uid") or "admin")
        return str(getattr(admin_obj, "email", None) or getattr(admin_obj, "username", None) or "admin")

    @router.get("/oauth/providers")
    def oauth_providers():
        return {
            "app": config.app_name,
            "providers": {
                "google": {
                    "enabled": True,
                    "configured": bool(config.google_client_id),
                    "client_id": config.google_client_id or None,
                    "start_url": f"{prefix}/oauth/google/start",
                    "native_url": f"{prefix}/google",
                    "exchange_url": f"{prefix}/oauth/exchange",
                    "mobile_redirect": config.mobile_redirect_uri,
                },
                "ldap": {"enabled": config.ldap_enabled},
                "local": {"enabled": config.local_enabled},
            },
            "superadmin_email": config.superadmin_emails[0],
            "allowed_roles": config.allowed_roles,
        }

    @router.get("/oauth/google/start")
    def oauth_google_start(
        request: Request,
        client: str = Query("web", pattern="^(web|mobile)$"),
        redirect: int = Query(0, ge=0, le=1),
        intent: str = Query("staff"),
        requested_role: Optional[str] = Query(None),
    ):
        _check_rate_limit(request, "oauth_start")
        if not config.google_client_id:
            if redirect == 1:
                err_target = (
                    f"{config.mobile_redirect_uri}?oauth_error=google_disabled"
                    if client == "mobile"
                    else f"{config.default_web_callback_path}?oauth_error=google_disabled"
                )
                return RedirectResponse(url=err_target, status_code=302)
            raise HTTPException(
                status_code=503,
                detail={"code": "GOOGLE_NOT_CONFIGURED", "message": "Defina GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET no .env"},
            )

        state = signer.sign(
            {"p": "google", "c": client, "i": intent, "rr": requested_role or config.default_role_on_auto_approve},
            ttl_seconds=600,
        )
        params = urllib.parse.urlencode(
            {
                "client_id": config.google_client_id,
                "redirect_uri": config.callback_url,
                "response_type": "code",
                "scope": "openid email profile",
                "access_type": "online",
                "prompt": "select_account",
                "state": state,
            }
        )
        auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{params}"
        if redirect == 1:
            return RedirectResponse(url=auth_url, status_code=302)
        return {"provider": "google", "client": client, "authorization_url": auth_url}

    @router.get("/oauth/google/callback")
    def oauth_google_callback(
        request: Request,
        code: Optional[str] = Query(None),
        state: Optional[str] = Query(None),
        error: Optional[str] = Query(None),
    ):
        client = "web"
        try:
            if error:
                raise OAuthDomainError("GOOGLE_ACCESS_DENIED", f"Google OAuth cancelado: {error}", 403)
            if not code or not state:
                raise OAuthDomainError("OAUTH_MISSING_PARAMS", "Parâmetros code/state ausentes", 400)
            state_data = signer.verify(state)
            client = state_data.get("c", "web")
            profile = exchange_fn(code, config)
            identity = store.resolve_or_create_google_user(
                profile,
                requested_role=state_data.get("rr"),
                intent=state_data.get("i", "staff"),
                ip_address=_client_ip(request),
                user_agent=request.headers.get("user-agent", ""),
            )
            exchange_code = signer.sign(
                {"t": "oauth-exchange", "u": identity["id"], "c": client},
                ttl_seconds=60,
            )
            metrics_registry.record_auth(config.app_name, "google_code", "success")
            base = config.mobile_redirect_uri if client == "mobile" else config.default_web_callback_path
            sep = "&" if "?" in base else "?"
            return RedirectResponse(url=f"{base}{sep}code={urllib.parse.quote(exchange_code)}", status_code=302)
        except OAuthDomainError as exc:
            metrics_registry.record_auth(config.app_name, "google_code", exc.code.lower())
            base = config.mobile_redirect_uri if client == "mobile" else config.default_web_callback_path
            sep = "&" if "?" in base else "?"
            return RedirectResponse(
                url=f"{base}{sep}oauth_error={urllib.parse.quote(exc.code)}&message={urllib.parse.quote(exc.message)}",
                status_code=302,
            )

    @router.post("/oauth/exchange")
    def oauth_exchange(body: OAuthExchangeBody, request: Request):
        _check_rate_limit(request, "oauth_exchange")
        try:
            claims = signer.verify(body.code)
            if claims.get("t") != "oauth-exchange":
                raise OAuthDomainError("OAUTH_INVALID_CODE", "Tipo de código OAuth inválido", 401)
            store.consume_exchange_code(body.code)
            identity = store.get_by_id(int(claims["u"]))
            if not identity or identity["status"] != "active" or not identity["is_approved"]:
                raise OAuthDomainError("APPROVAL_PENDING", "Conta não ativa ou aguardando aprovação", 403)
            metrics_registry.record_auth(config.app_name, "google_exchange", "success")
            return issue_session_callback(identity)
        except OAuthDomainError as exc:
            metrics_registry.record_auth(config.app_name, "google_exchange", exc.code.lower())
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})

    @router.post("/google")
    def google_native_login(body: GoogleIdTokenBody, request: Request):
        _check_rate_limit(request, "google_native")
        raw_token = body.id_token or body.credential or body.token
        try:
            profile = id_verifier.verify(raw_token or "")
            identity = store.resolve_or_create_google_user(
                profile,
                requested_role=body.role,
                intent=body.intent or "staff",
                ip_address=_client_ip(request),
                user_agent=request.headers.get("user-agent", ""),
            )
            metrics_registry.record_auth(config.app_name, "google_id_token", "success")
            return issue_session_callback(identity)
        except OAuthDomainError as exc:
            metrics_registry.record_auth(config.app_name, "google_id_token", exc.code.lower())
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})

    @router.get("/oauth/pending")
    def list_pending_oauth_users(admin=Depends(require_superadmin_dep)):
        return {"items": store.list_users("pending_approval")}

    @router.get("/oauth/users")
    def list_all_oauth_users(admin=Depends(require_superadmin_dep)):
        return {"items": store.list_users()}

    @router.post("/oauth/users/{user_id}/approve")
    def approve_oauth_user(user_id: int, body: ApproveBody, request: Request, admin=Depends(require_superadmin_dep)):
        try:
            return store.approve_user(user_id, _actor_email(admin), role=body.role, ip=_client_ip(request))
        except OAuthDomainError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})

    @router.post("/oauth/users/{user_id}/reject")
    def reject_oauth_user(user_id: int, request: Request, admin=Depends(require_superadmin_dep)):
        try:
            return store.reject_user(user_id, _actor_email(admin), ip=_client_ip(request))
        except OAuthDomainError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})

    @router.post("/oauth/users/{user_id}/role")
    def update_oauth_user_role(user_id: int, body: RoleUpdateBody, request: Request, admin=Depends(require_superadmin_dep)):
        try:
            return store.update_role(user_id, body.role, _actor_email(admin), ip=_client_ip(request))
        except OAuthDomainError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})

    @router.post("/oauth/users/{user_id}/revoke")
    def revoke_oauth_user(user_id: int, body: RevokeBody, request: Request, admin=Depends(require_superadmin_dep)):
        try:
            return store.revoke_sessions(user_id, _actor_email(admin), block=body.block, ip=_client_ip(request))
        except OAuthDomainError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})

    @router.get("/oauth/invitations")
    def list_oauth_invitations(admin=Depends(require_superadmin_dep)):
        return {"items": store.list_invitations()}

    @router.post("/oauth/invitations", status_code=201)
    def create_oauth_invitation(body: InvitationCreateBody, request: Request, admin=Depends(require_superadmin_dep)):
        try:
            return store.create_invitation(body.email, body.role, _actor_email(admin), body.ttl_hours, ip=_client_ip(request))
        except OAuthDomainError as exc:
            raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message})

    @router.get("/audit/immutable")
    def get_immutable_audit(limit: int = Query(100, ge=1, le=500), admin=Depends(require_superadmin_dep)):
        return {"items": store.audit.list_entries(limit)}

    @router.get("/audit/immutable/verify")
    def verify_immutable_audit(admin=Depends(require_superadmin_dep)):
        return store.audit.verify_chain()

    return router, store
