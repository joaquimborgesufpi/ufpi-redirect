# ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway — v2.0.0

> **Ecossistema UFPI CAFS (`infra-claus`)** | **Metodologia:** Spec-Driven Development (SDD) | **SuperAdmin:** `joaquimborges@ufpi.edu.br`

## Visão Geral
Gateway de redirecionamento instantâneo para o portal cativo Wi-Fi institucional (Palo Alto `:6082`) evoluído para gerenciador dinâmico de rotas curtas `/r/{slug}` com analytics de acessos em tempo real e console administrativo.

- **URL / API:** `https://conectacafs.ufpicafs.ufpi.br`
- **Stack:** `Python 3.11 + FastAPI + SQLite WAL + Uvicorn + HTML5/CSS3/Vanilla JS + QR Codes & Cartazes A4`
- **Autenticação:** Portal público em `/` e `/r/{slug}` (sem login para usuários Wi-Fi); painel administrativo `/admin` e mutações `/api/redirects` protegidos por Google OAuth (`joaquimborges@ufpi.edu.br` super_admin) + OpenLDAP bind.
- **Par Mobile:** `conectacafs-mobile`

## Documentação Completa (SDD — Padrão `HOSTNET/docs`)
- **Análise & Especificação (`docs/00_analise/`):**
  - [01 — Design System & UI/UX (WCAG AA)](docs/00_analise/01_design_system.md)
  - [02 — Visão Geral, Personas & Fluxogramas](docs/00_analise/02_ideacao.md)
  - [03 — PRD & SRS (Requisitos + Given-When-Then + LGPD)](docs/00_analise/03_prd.md)
  - [04 — Decisões Arquiteturais (ADRs) & Diagramas](docs/00_analise/04_decisoes_tec.md)
  - [05 — Functional Specification Document (FSD)](docs/00_analise/05_fsd.md)
  - [06 — Validação Gatekeeper & Scores >= 8.0/10](docs/00_analise/06_validacao_fsd.md)
  - [07 — Contratos OpenAPI 3.1](docs/00_analise/07_contratos_api_openapi.md)
- **Engenharia, Segurança & Operação (`docs/01_codificacao/`):**
  - [Observabilidade, NDJSON, Correlation ID & Probes](docs/01_codificacao/05_observabilidade_telemetria.md)
  - [Checklist de Segurança & OWASP Top 10](docs/01_codificacao/seguranca_checklist.md)
  - [Plano de Testes, QA & Chaos Engineering](docs/01_codificacao/plano_execucao.md)
  - [Guia de Deploy, Docker / APK & AAB](docs/01_codificacao/deploy_guide.md)
  - [Protocolo Git & GitHub](docs/01_codificacao/git_github_protocol.md)
- [Changelog v2.0.0](docs/changelog.md)
