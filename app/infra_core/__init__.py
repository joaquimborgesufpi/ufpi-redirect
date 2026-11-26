"""Shared UFPI CAFS Infra-Claus Enterprise Core (Google OAuth, RBAC, Immutable Audit, Security, Metrics)."""
from .google_oauth_engine import (
    EphemeralSigner,
    GoogleIdTokenVerifier,
    GoogleOAuthConfig,
    GoogleOAuthStore,
    ImmutableAuditStore,
    OAuthDomainError,
    create_google_oauth_router,
)
from .prometheus_metrics import PrometheusMetricsMiddleware, metrics_registry
from .security_middleware import (
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    escape_ldap_dn,
    escape_ldap_filter,
    parse_cors_origins,
)

__all__ = [
    "EphemeralSigner",
    "GoogleIdTokenVerifier",
    "GoogleOAuthConfig",
    "GoogleOAuthStore",
    "ImmutableAuditStore",
    "OAuthDomainError",
    "create_google_oauth_router",
    "PrometheusMetricsMiddleware",
    "metrics_registry",
    "SecurityHeadersMiddleware",
    "SlidingWindowRateLimiter",
    "escape_ldap_dn",
    "escape_ldap_filter",
    "parse_cors_origins",
]
