# 03 - PRODUCT REQUIREMENTS DOCUMENT (PRD & SRS) — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

> **Status:** `APROVADO` | **Versão:** `2.0.0` | **Última Atualização:** `2026-11-26` | **Owner:** `joaquimborges@ufpi.edu.br`

## 1. Objetivos & KPIs Mensuráveis
| KPI / Métrica | Meta Mensurável | Avaliação |
| :--- | :--- | :--- |
| Disponibilidade Operacional (SLO) | >= 99.5% | Contínuo (Prometheus) |
| Latência de API (p95) | < 200 ms | Contínuo (Histograma `/metrics`) |
| Segurança (CVSS >= 7.0) | 0 vulnerabilidades críticas | Gate de CI (`security-audit.sh`) |
| Paridade Auth (Google OAuth + LDAP/AD) | 100% funcional e testada | E2E automatizado |

## 2. Requisitos Funcionais (RFs) & Critérios de Aceite
### [RF001] Preservação 100% do Portal Cativo Wi-Fi
- **Descrição:** Manter redirecionamento em `/` para `https://login.ufpicafs.ufpi.br:6082/...` e cartazes A4 para impressão.
- **Critério de Aceite (Given-When-Then):** Given dispositivo conectado ao Wi-Fi When abre `/` Then redireciona ao portal cativo em 5s ou clique imediato.

### [RF002] Roteamento Dinâmico `/r/{slug}` com Analytics
- **Descrição:** Resolver slugs validados (`^[a-z0-9][a-z0-9_-]{0,63}$`) em SQLite WAL contabilizando `hits` e `last_hit_at`.
- **Critério de Aceite (Given-When-Then):** Given slug `vpn` ativo When GET /r/vpn Then retorna HTTP 302 para https://vpnufpi.ufpicafs.ufpi.br e incrementa contador.

### [RF003] Administração Segura com Google OAuth + OpenLDAP
- **Descrição:** Restringir criação/edição/remoção de rotas a admins autenticados via Google OAuth ou OpenLDAP.
- **Critério de Aceite (Given-When-Then):** Given requisição anônima When POST /api/redirects Then retorna HTTP 401.

## 3. Requisitos Não Funcionais (RNFs)
- **[RNF001] Segurança:** Zero segredos hardcoded; JWT HS256 validado em servidor; TLS obrigatório; headers OWASP; auditoria append-only SHA-256.
- **[RNF002] Observabilidade:** Logs estruturados NDJSON com `X-Correlation-Id`, redaction de PII (`LGPD003`), probes `/health/live`, `/health/ready` e `/metrics`.
- **[RNF003] Acessibilidade & UX:** WCAG 2.1 AA, Dark/Light mode e responsividade total.
- **[RNF004] Qualidade:** Score mínimo >= 8.0/10 em Arquitetura, Design, Código Limpo, Segurança, Testes e Documentação.

## 4. Regras de Negócio Unificadas & LGPD
- **[RN001] SuperAdmin Canônico:** `joaquimborges@ufpi.edu.br` detém governança global OAuth em todas as aplicações.
- **[RN002] Preservação do Legado:** Nenhuma rotina de login LDAP, Active Directory ou conta local existente pode ser removida.
- **[RN003] Imutabilidade de Auditoria:** Triggers de banco proíbem `UPDATE` e `DELETE` na trilha de auditoria.
- **[LGPD001-003] Privacy by Design:** Minimização de dados, sanitização automática de senhas/tokens em logs (`redact_sensitive`) e suporte à revogação/exclusão de contas.
