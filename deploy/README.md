# Deploy

This folder holds the **observability assets** for the stack (Grafana dashboards,
Prometheus scrape config, and alert rules).

For a **fully runnable, end-to-end stack** — Envoy + the WASM filter +
`authz-service` + real gRPC/REST/WebSocket backends + a mock WAF, exercising the
inline-WAF model with per-message allow/deny — use the integration harness, which
comes up with a single `docker compose up` (backends and `authz-service` pulled
from GHCR):

**→ [`grpc-server-streaming` repo, `deploy/`](https://github.com/rajmohanram/grpc-server-streaming/tree/main/deploy)**

That harness is the single source of truth for the runnable configuration, so it
is not duplicated here.

## Observability

See [`observability/`](observability/) for the monitoring setup:

| Path | Purpose |
| --- | --- |
| `observability/grafana/wasm-filter-dashboard.json` | Envoy WASM filter dashboard (per-protocol allow/deny, authz latency) |
| `observability/grafana/authz-service-dashboard.json` | authz-service dashboard (decisions, WAF, latency by protocol) |
| `observability/prometheus/scrape-config.example.yml` | Example Prometheus scrape jobs |
| `observability/prometheus/alerts.yml` | Alerting rules |

The filter exposes `wasm_authz_*` stats via Envoy's `/stats/prometheus`; the
authz-service exposes `authz_*` / `waf_*` via `/metrics` on its dedicated
plain-HTTP metrics port (`METRICS_PORT`, default `9090`). See
[`observability/README.md`](observability/README.md) for scrape + import steps.
