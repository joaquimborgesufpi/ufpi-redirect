# 05 - FUNCTIONAL SPECIFICATION DOCUMENT (FSD) — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

> **Status:** `APROVADO` | **Versão:** `2.0.0` | **Atualização:** `2026-11-26`

## 1. Catálogo de Endpoints & Contratos Funcionais
| Método | Rota | Descrição Funcional | Permissão |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Landing page de redirecionamento instantâneo Wi-Fi CAFS (preservada) | Público |
| `GET` | `/r/{slug}` | Redirecionamento dinâmico HTTP 301/302 com incremento real de cliques | Público |
| `GET` | `/api/redirects` | Lista rotas institucionais ativas (`/r/wifi`, `/r/vpn`, `/r/ldap`, `/r/switches`, `/r/ceua`, `/r/samba`, `/r/grafana`) | Público |
| `POST/PUT/DELETE` | `/api/redirects/{slug}` | CRUD administrativo de rotas dinâmicas com validação de esquema URL | Admin / SuperAdmin |
| `POST` | `/api/auth/login & /api/auth/oauth/*` | Login OpenLDAP + Google OAuth 2.0 | Público |
| `GET` | `/admin` | Console administrativo moderno Dark/Light sem CDNs | Público (auth via API) |
| `GET` | `/health & /health/live & /health/ready & /metrics` | Healthchecks e telemetria Prometheus | Interno/Monitoring |

## 3. Catálogo de Casos de Borda (Edge Cases) & Tratamento de Erros
| Cenário | Entrada / Condição | Comportamento Esperado |
| :--- | :--- | :--- |
| Credenciais inválidas | Senha incorreta LDAP/AD/Local | HTTP `401` sem enumeração de usuário + registro em auditoria |
| Novo usuário Google sem convite | E-mail diferente de `joaquimborges@ufpi.edu.br` | HTTP `403 APPROVAL_PENDING` + enfileiramento para aprovação 1-clique |
| Reuso de código OAuth (Replay) | Envio duplicado do mesmo `code` | HTTP `401 OAUTH_CODE_USED` (hash SHA-256 já consumido) |
| Payload malicioso (SQLi/XSS/Traversal) | Metacaracteres na URL ou filtros LDAP | Bloqueado pelo WAF Gateway (HTTP `403`) e neutralizado por escaping RFC 4515 / parameterized queries |
| Token expirado | Access JWT após TTL | HTTP `401` (com auto-refresh onde suportado ou retorno seguro à tela de login) |
