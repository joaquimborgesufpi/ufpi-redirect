# GUIA DE IMPLANTAÇÃO, OPERAÇÃO & CI/CD — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

## 1. Deploy em Produção (Docker Compose)
1. Copie `.env.example` para `.env` e preencha segredos (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, senhas LDAP/DB e `JWT_SECRET_KEY`).
2. Execute:
```bash
docker compose up -d --build
```
3. Valide probes e telemetria:
```bash
curl -s http://127.0.0.1:8444/redirect/health/live
curl -s http://127.0.0.1:8444/redirect/api/auth/oauth/providers
curl -s http://127.0.0.1:8444/redirect/metrics | head -n 15
```

## 2. Variáveis de Ambiente Obrigatórias (`.env`)
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_ALLOWED_CLIENT_IDS`
- `GOOGLE_SUPERADMIN_EMAILS=joaquimborges@ufpi.edu.br`
- `JWT_SECRET_KEY` (>= 32 caracteres aleatórios)
- Variáveis institucionais de diretório (`LDAP_*` / `AD_*`) e banco de dados (`DATABASE_URL` / `POSTGRES_*`).

## 3. Referência Google Play Console
Consulte `docs/PLAY_CONSOLE_PUBLICATION_GUIDE.md` no workspace raiz para respostas completas de Segurança dos Dados, Privacidade, OAuth Consent Screen e assets em `docs/play-store/`.
