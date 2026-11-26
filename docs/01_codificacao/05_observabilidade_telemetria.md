# 05 - OBSERVABILIDADE, TELEMETRIA & LOGS ESTRUTURADOS — ConectaCAFS — Dynamic Redirect & Wi-Fi Captive Gateway
<!-- Metodologia: Spec-Driven Development (SDD) — Padrão HOSTNET/docs -->

## 1. Logs Estruturados NDJSON & Redaction LGPD
Todas as requisições produzem logs estruturados (NDJSON) ingeridos pelo **Promtail → Grafana Loki**, incluindo `timestamp`, `level`, `service`, `trace_id`, `method`, `route`, `status_code` e `duration_ms`.
Campos sensíveis (`password`, `senha`, `token`, `authorization`, `secret`, `private_key`, `cpf`) passam por `redact_sensitive()` → `[REDACTED]`.

## 2. Rastreamento Distribuído (`X-Correlation-Id`)
- Toda requisição herda `X-Correlation-Id` / `X-Request-Id` ou recebe novo UUID v4.
- O cabeçalho `X-Correlation-Id` é devolvido em todas as respostas HTTP para correlação imediata entre Frontend/Mobile, API Gateway e Loki.

## 3. Probes & Métricas Prometheus
- `GET /health/live` → `200 {"status": "UP"}`
- `GET /health/ready` → `200 {"status": "READY", "uptime_seconds": ...}`
- `GET /metrics` → coletado a cada 15s pelo `infra-prometheus` (`:9090`) e exibido no Grafana Dashboard `09 - Infra-Claus Observability, Auth & Zero Trust`.
