# CHECKLIST DE SEGURANÇA, OWASP TOP 10 & COMPLIANCE — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

## 1. Correções Críticas & Hardening Aplicados na v2.0.0
- [x] Corrigido healthcheck Docker quebrado (`curl` ausente) substituindo por probe Python nativo.
- [x] Validação estrita de slug (regex) e esquema `http://`/`https://` prevenindo Open Redirect malicioso (`javascript:`, `data:`).
- [x] Eliminado path absoluto hardcoded no volume do `docker-compose.yml` + `no-new-privileges:true`.

## 2. Matriz OWASP Top 10 (Verificada)
- [x] **A01 Broken Access Control:** RBAC explícito + SuperAdmin `joaquimborges@ufpi.edu.br` + proteção contra IDOR.
- [x] **A02 Cryptographic Failures:** TLS obrigatório, bcrypt/PBKDF2/SSHA256, chaves X25519 reais, Android Keystore.
- [x] **A03 Injection:** Queries parametrizadas, `escape_filter_chars`/`escape_ldap_dn`, `shlex.quote()`, WAF Gateway.
- [x] **A05 Security Misconfiguration:** Zero credenciais hardcoded, `.env` fora do Git, headers OWASP, CORS explícito.
- [x] **A07 Identification & Auth Failures:** Rate limiting deslizante, anti-replay SHA-256 em códigos OAuth 60s, validação estrita `iss`/`aud`/`exp`/`email_verified`.
- [x] **A09 Logging & Monitoring:** Auditoria imutável SHA-256 append-only (triggers SQLite) + Prometheus/Loki/Alertmanager.
