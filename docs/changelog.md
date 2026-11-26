# CHANGELOG — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway

## [2.0.0] - 2026-11-26
### Adicionado
- Autenticação Google OAuth 2.0 (padrão `systemware-os`) com elevação automática do SuperAdmin `joaquimborges@ufpi.edu.br` e fila de aprovação 1-clique, preservando integralmente o login LDAP/AD/Local.
- Documentação completa Spec-Driven Development (SDD) em `docs/00_analise/` e `docs/01_codificacao/` (13 documentos no padrão `HOSTNET/docs`).
- Observabilidade nativa Prometheus `/metrics`, logs NDJSON com redaction de PII, `X-Correlation-Id` e probes `/health/live` & `/health/ready`.
- Auditoria imutável SHA-256 append-only.

### Corrigido & Blindado
- Mitigação de vulnerabilidades críticas OWASP Top 10, validação rigorosa de inputs e hardening de containers/app.
