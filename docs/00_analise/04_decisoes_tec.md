# 04 - DECISÕES ARQUITETURAIS (ADRs) & STACK TECNOLÓGICA — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

> **Status:** `APROVADO` | **Versão:** `2.0.0` | **Data:** `2026-11-26`

## 1. Stack Tecnológica Validada
- **Stack:** `Python 3.11 + FastAPI + SQLite WAL + Uvicorn + HTML5/CSS3/Vanilla JS + QR Codes & Cartazes A4`
- **Domínio / API:** `https://conectacafs.ufpicafs.ufpi.br`
- **Autenticação:** Portal público em `/` e `/r/{slug}` (sem login para usuários Wi-Fi); painel administrativo `/admin` e mutações `/api/redirects` protegidos por Google OAuth (`joaquimborges@ufpi.edu.br` super_admin) + OpenLDAP bind.

## 2. Diagrama de Arquitetura de Componentes (Mermaid.js)
```mermaid
flowchart LR
    Client["Web SPA / Mobile Clients"] -->|"HTTPS TLS 1.2+"| NPM["Nginx Proxy Manager / API Gateway WAF (:8444)"]
    NPM --> App["ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway"]
    App --> OAuth["Google OAuth 2.0 (oauth2.googleapis.com)"]
    App --> Dir["OpenLDAP (:389) / Samba4 AD (10.130.0.100)"]
    App --> Audit["SQLite WAL Immutable Audit (SHA-256)"]
    App -.->|"/metrics + NDJSON"| Obs["Prometheus + Loki + Grafana"]
```

## 3. Architecture Decision Records (ADRs)
- **ADR-001 (Clean Architecture / Modularidade):** Separação estrita entre camada de transporte (routers/screens), serviços de domínio (`infra_core`, serviços LDAP/ZTNA/RADIUS) e persistência.
- **ADR-002 (Google OAuth Híbrido `systemware-os`):** Adoção do fluxo browser→deep-link com código efêmero HMAC 60s single-use (além de ID Token) eliminando falhas `DEVELOPER_ERROR (10)` do Google Play Services em dispositivos institucionais.
- **ADR-003 (Zero Segredos no Repositório):** Todo segredo reside exclusivamente em `.env` (ignorado pelo Git) e `signing.env` fora do versionamento.
- **ADR-004 (Observabilidade Nativa Zero-Overhead):** Middleware próprio de Prometheus `/metrics`, Correlation ID (`X-Correlation-Id`), logs NDJSON com redaction de PII e probes `/health/live` e `/health/ready`.
