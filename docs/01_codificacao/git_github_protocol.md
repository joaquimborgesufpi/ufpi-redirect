# PROTOCOLO GIT & GITHUB — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway (`joaquimborgesufpi/ufpi-redirect`)
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

## 1. Repositório Oficial & Convenções
- **Remoto:** `git@github.com:joaquimborgesufpi/ufpi-redirect.git`
- **Branch Principal:** `main`
- **Tag de Release Estável:** `v2.0.0`
- **Higiene Obrigatória (`.gitignore`):** `.env`, `*.key`, `*.pem`, `*.keystore`, `signing.env`, `node_modules/`, `android/build/`, `*.db`, `*.tar.gz` **nunca** são versionados.

## 2. Fluxo de Sincronização & Rollback
```bash
git checkout main
git push -u origin main --tags
# Rollback seguro:
git checkout tags/v2.0.0
```
