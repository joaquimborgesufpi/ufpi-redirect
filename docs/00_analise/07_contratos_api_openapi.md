# 07 - CONTRATOS DE API (OPENAPI 3.1) — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

```yaml
openapi: 3.1.0
info:
  title: "ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway API"
  version: "2.0.0"
  description: "Contrato OpenAPI 3.1 padronizado sob metodologia SDD UFPI CAFS (Google OAuth + LDAP/AD)."
servers:
  - url: "https://conectacafs.ufpicafs.ufpi.br"
    description: "Produção UFPI CAFS (HTTPS)"
  - url: "http://10.130.0.102:8444/redirect"
    description: "API Gateway Unificado com WAF & Rate-Limiting"
paths:
  /api/auth/login:
    post:
      summary: "Autenticação Corporativa Existente (LDAP / AD / Local)"
      responses:
        "200": { description: "JWT emitido com sucesso" }
        "401": { description: "Credenciais inválidas" }
        "429": { description: "Rate limit excedido" }
  /api/auth/oauth/providers:
    get:
      summary: "Descoberta de provedores (Google OAuth, LDAP, Local e SuperAdmin)"
      responses:
        "200": { description: "Metadados públicos dos provedores" }
  /api/auth/oauth/google/start:
    get:
      summary: "Inicia Authorization Code Flow com state HMAC-SHA256 (10m)"
      responses:
        "302": { description: "Redirecionamento para accounts.google.com" }
  /api/auth/oauth/exchange:
    post:
      summary: "Troca código efêmero single-use (60s anti-replay) por JWT"
      responses:
        "200": { description: "Sessão iniciada com sucesso" }
        "401": { description: "Código expirado ou já utilizado" }
  /api/auth/google:
    post:
      summary: "Login direto com Google ID Token (verificado em tokeninfo)"
      responses:
        "200": { description: "Sessão iniciada com sucesso" }
        "403": { description: "APPROVAL_PENDING ou APPROVAL_REJECTED" }
  /health/live:
    get:
      summary: "Liveness Probe (< 5ms)"
      responses:
        "200": { description: "Processo operacional (UP)" }
  /health/ready:
    get:
      summary: "Readiness Probe"
      responses:
        "200": { description: "Pronto para tráfego (READY)" }
  /metrics:
    get:
      summary: "Métricas Prometheus (Exposition Format 0.0.4)"
      responses:
        "200": { description: "Métricas HTTP, latência e eventos de autenticação" }
```
