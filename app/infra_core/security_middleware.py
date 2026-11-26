"""
Security headers, safe CORS parsing, LDAP injection escaping, and sliding-window rate limiting.
Zero external dependencies beyond Python stdlib + Starlette/FastAPI.
"""
from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional

SENSITIVE_KEYS = frozenset({
    "password",
    "senha",
    "new_password",
    "current_password",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "authorization",
    "secret",
    "client_secret",
    "private_key",
    "private_key_enc",
    "cpf",
    "cnpj",
    "chave_pix",
})


def redact_sensitive(data: Any) -> Any:
    """Recursively redact PII and secrets from dicts/lists before logging (LGPD003)."""
    if isinstance(data, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in SENSITIVE_KEYS else redact_sensitive(v))
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_sensitive(item) for item in data]
    return data

try:
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import Response
except ImportError:  # pragma: no cover - allows domain unit tests without FastAPI/Starlette
    BaseHTTPMiddleware = object  # type: ignore
    Request = object  # type: ignore
    Response = object  # type: ignore


def escape_ldap_filter(value: str) -> str:
    """RFC 4515 LDAP search filter escaping to prevent LDAP Injection."""
    if value is None:
        return ""
    s = str(value)
    replacements = [
        ("\\", r"\5c"),
        ("*", r"\2a"),
        ("(", r"\28"),
        (")", r"\29"),
        ("\x00", r"\00"),
    ]
    for old, new in replacements:
        s = s.replace(old, new)
    return s


def escape_ldap_dn(value: str) -> str:
    """RFC 4514 LDAP DN value escaping to prevent DN Injection."""
    if value is None:
        return ""
    s = str(value).strip()
    if not s:
        return ""
    out = []
    for i, ch in enumerate(s):
        if ch in r',+"<>\#;=':
            out.append("\\" + ch)
        elif ch == "\x00":
            out.append(r"\00")
        elif i == 0 and ch in (" ", "#"):
            out.append("\\" + ch)
        elif i == len(s) - 1 and ch == " ":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def parse_cors_origins(env_value: Optional[str], defaults: List[str]) -> List[str]:
    """Return strict explicit CORS origins (never wildcard '*' when allow_credentials=True)."""
    if env_value:
        origins = [o.strip() for o in env_value.split(",") if o.strip() and o.strip() != "*"]
        if origins:
            return origins
    return [o for o in defaults if o and o != "*"]


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds OWASP recommended HTTP security headers to every response."""

    def __init__(self, app, csp: Optional[str] = None):
        super().__init__(app)
        self.csp = csp

    async def dispatch(self, request: Request, call_next) -> Response:
        correlation_id = (
            request.headers.get("x-correlation-id")
            or request.headers.get("x-request-id")
            or str(uuid.uuid4())
        )
        try:
            request.state.correlation_id = correlation_id
        except Exception:
            pass
        response = await call_next(request)
        response.headers.setdefault("X-Correlation-Id", correlation_id)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-XSS-Protection", "0")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=()",
        )
        if self.csp:
            response.headers.setdefault("Content-Security-Policy", self.csp)
        return response


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with automatic stale bucket eviction."""

    def __init__(self, max_requests: int = 20, window_seconds: int = 60, max_keys: int = 10000):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_gc = time.monotonic()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if now - self._last_gc > self.window_seconds or len(self._buckets) > self.max_keys:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] < cutoff]
                for k in stale:
                    del self._buckets[k]
                self._last_gc = now

            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True
