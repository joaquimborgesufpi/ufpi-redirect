# 02 - VISÃO GERAL, ESCOPO CONCEITUAL & IDEAÇÃO — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

> **Status:** `APROVADO` | **Versão:** `2.0.0` | **Atualização:** `2026-11-26`

## 1. Propósito de Negócio
Gateway de redirecionamento instantâneo para o portal cativo Wi-Fi institucional (Palo Alto `:6082`) evoluído para gerenciador dinâmico de rotas curtas `/r/{slug}` com analytics de acessos em tempo real e console administrativo.

## 2. Personas & Atores do Ecossistema
- **Usuário Wi-Fi / Comunidade Acadêmica:** Acessa `/` para redirecionamento automático ao login da rede ou usa links curtos `/r/vpn`, `/r/ceua`, `/r/ldap`.
- **Super Admin (`joaquimborges@ufpi.edu.br`) & Admin NTI:** Cria, edita, ativa/desativa e monitora cliques nas rotas institucionais via `/admin` com auditoria SHA-256.

## 3. Fluxograma de Interação & Autenticação Dupla (Mermaid.js)
```mermaid
flowchart TD
    U["Usuário (Navegador Web)"] --> AUTH{"Escolha de Autenticação"}
    AUTH -->|"Google OAuth 2.0"| GO["GET /api/auth/oauth/google/start?client=web"]
    GO --> EX["POST /api/auth/oauth/exchange (single-use 60s)"]
    AUTH -->|"LDAP / AD / Local (Preservado)"| LD["POST /api/auth/login"]
    EX --> GOV{"Governança RBAC"}
    GOV -->|"joaquimborges@ufpi.edu.br"| SA["Auto-Elevação super_admin"]
    GOV -->|"Convite Ativo"| INV["Consome Convite -> Ativo"]
    GOV -->|"Sem Convite"| PEND["403 APPROVAL_PENDING (Fila 1-Clique)"]
    SA --> APP["Sessão JWT + Auditoria Imutável SHA-256"]
    INV --> APP
    LD --> APP
```
