# 01 - DESIGN SYSTEM & DIRETRIZES DE UI/UX — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

> **Status:** `APROVADO` | **Versão:** `2.0.0` | **Atualização:** `2026-11-26` | **SuperAdmin:** `joaquimborges@ufpi.edu.br`

## 1. Princípios de UI/UX & Acessibilidade (WCAG 2.1 AA)
- **Contraste mínimo:** >= 4.5:1 para texto normal e >= 3:1 para elementos grandes/ícones em ambos os modos (Dark & Light).
- **Zero Ruído Cognitivo:** Hierarquia clara para ações críticas de infraestrutura, confirmação explícita em ações destrutivas e feedback visual < 100ms.
- **Responsividade & Ergonomia:** Mobile-first responsivo (360px a 2560px) com navegação por teclado e foco visível.

## 2. Design Tokens Oficiais
```css
:root {
  --brand-accent: #0284C7;
  --bg-dark-primary: #0A1D37;
  --bg-surface-dark: #111827;
  --bg-surface-dark-2: #1E293B;
  --border-dark: #263449;
  --text-dark-main: #F1F5F9;
  --text-dark-muted: #94A3B8;

  --bg-light-primary: #F1F5F9;
  --bg-surface-light: #FFFFFF;
  --border-light: #CBD5E1;
  --text-light-main: #0F172A;
  --text-light-muted: #475569;

  --status-success: #10B981;
  --status-warning: #F59E0B;
  --status-danger: #EF4444;
  --status-info: #3B82F6;
}
```

## 3. Tipografia, Espaçamento & Identidade Visual
- **Fontes:** `Inter`, `Roboto`, `system-ui`, sans-serif (interface); `JetBrains Mono`, `Fira Code`, monospace (IPs, CIDRs, hashes SHA-256, logs e CLI).
- **Grid:** Múltiplos estritos de `4px` / `8px`.
- **Identidade de Marca:** Ícone adaptativo exclusivo gerado em `1024x1024`, `512x512` (Play Store) e `mipmap-{mdpi..xxxhdpi}` (safe zone 66%), cor de fundo `#0A1D37` e destaque `#0284C7`.
