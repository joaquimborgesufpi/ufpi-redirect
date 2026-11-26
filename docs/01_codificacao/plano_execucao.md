# PLANO DE TESTES, QA & CHAOS ENGINEERING — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

## 1. Pirâmide de Testes & Comandos Reais
| Camada | Escopo Validado | Comando / Execução |
| :--- | :--- | :--- |
| **Unitários** | Signer HMAC, Verifier ID Token, SuperAdmin auto-elevation, fila de aprovação, anti-replay, hash-chain SHA-256, escaping LDAP, redaction PII | `python3 -m unittest discover -s ../shared/tests -v` |
| **Segurança / Static Gate** | Permissões RADIUS, zero senhas hardcoded em Dockerfiles, `shlex.quote()` | `../scripts/security-audit.sh` |
| **Integração & E2E Live** | API Gateway WAF (403 SQLi/XSS/Traversal), OAuth providers (6/6), Login LDAP/Local preservado, `/metrics`, Prometheus 7/7 UP, Loki ready | `python3 ../scripts/e2e_validate_production.py` |
| **Assinatura Mobile** | Verificação de certificado release e metadados `versionCode=2`, `versionName=2.0.0`, SDK 35 | `apksigner verify` + `aapt dump badging` |

## 2. Cenários de Resiliência & Chaos Engineering
1. **Indisponibilidade LDAP/AD:** Autenticação fail-closed (nunca concede privilégios administrativos indevidos) e Google OAuth permanece operacional.
2. **Reinício de Container Backend:** API Gateway executa circuit breaking (`max_fails=3 fail_timeout=30s`) e Prometheus dispara alerta `CoreServiceDown`.
3. **Falha de Google Play Services no Mobile:** Fluxo browser→deep-link (`ufpi-redirect://oauth/callback`) garante autenticação sem erro 10.
4. **Tentativa de Adulteração de Logs:** Triggers SQLite abortam `UPDATE`/`DELETE` e `/audit/immutable/verify` detecta qualquer corrupção na cadeia SHA-256.
