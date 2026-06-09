# Observability

Ready-to-use Prometheus + Grafana assets for the `authz-service` metrics
(exposed at `GET /metrics` on the dedicated plain-HTTP metrics port — `METRICS_PORT`,
default `9090` — when `ENABLE_METRICS=true`, which is the default).

```text
observability/
├── grafana/
│   ├── authz-service-dashboard.json   authz-service dashboard (decisions, WAF, latency by proto)
│   └── wasm-filter-dashboard.json     Envoy WASM filter dashboard (allow/deny by proto, latency)
└── prometheus/
    ├── alerts.yml                     Alerting rules
    └── scrape-config.example.yml      Example scrape job
```

## 1. Scrape the service

Merge `prometheus/scrape-config.example.yml` into your `prometheus.yml`
(`scrape_configs:`). It defines a job named **`authz-service`** — the alert rules
reference that job name, so keep it (or update both).

The service serves metrics on a dedicated plain-HTTP port (`METRICS_PORT`, default
`9090`), separate from the main authz port and never over TLS — scrape it with
`scheme: http`.

## 2. Load the alert rules

Reference `alerts.yml` from `prometheus.yml`:

```yaml
rule_files:
  - /etc/prometheus/alerts.yml
```

| Alert | Severity | Fires when |
| --- | --- | --- |
| `AuthzServiceDown` | critical | target unscrapable for 2m |
| `WAFCircuitBreakerOpen` | critical | `waf_circuit_breaker_state == 2` |
| `WAFHighErrorRate` | warning | >5% of WAF calls error (5m) |
| `WAFLoadShedding` | warning | concurrency limit shedding (5m) |
| `AuthzHighDenyRatio` | warning | >50% of requests denied (10m) |
| `AuthzHighLatencyP99` | warning | authz p99 > 250ms (10m) |
| `WAFHighLatencyP99` | warning | authz→WAF p99 > 1s (10m) |
| `AuthzPanics` | warning | any recovered panic (5m) |

Thresholds are starting points — tune them to your SLOs. Validate with
`promtool check rules prometheus/alerts.yml`.

## 3. Import the dashboards

Grafana → **Dashboards → New → Import** → upload each JSON, then pick your
Prometheus data source (both expose a `Data source` variable, so they are not
pinned to a specific instance):

- **`grafana/authz-service-dashboard.json`** — reads the **authz-service**
  `/metrics`: allow/deny rates, decisions by reason **and protocol**, WAF
  outcomes, authz + WAF latency percentiles (p50/p95/p99), resilience events +
  panics, goroutines, process memory.
- **`grafana/wasm-filter-dashboard.json`** — reads **Envoy's**
  `/stats/prometheus` (a separate scrape target — scrape the Envoy admin
  endpoint): per-protocol allow/deny (`wasm_authz_*`), per-message authz
  round-trip latency, dispatch failures, and uninspectable denials.

The two latency views nest: the filter's `wasm_authz_latency_ms` is the outer
band that contains the authz-service handler latency, which contains the WAF
call latency — so you can localize where a per-message slowdown originates.

## Metric reference

See [`../../docs/authz-service.md`](../../docs/authz-service.md#health--metrics)
for the full metric list and example PromQL.
