# Observability

Ready-to-use Prometheus + Grafana assets for the `authz-service` metrics
(exposed at `GET /metrics` when `ENABLE_METRICS=true`).

```text
observability/
├── grafana/
│   └── authz-service-dashboard.json   Importable Grafana dashboard
└── prometheus/
    ├── alerts.yml                     Alerting rules
    └── scrape-config.example.yml      Example scrape job
```

## 1. Scrape the service

Merge `prometheus/scrape-config.example.yml` into your `prometheus.yml`
(`scrape_configs:`). It defines a job named **`authz-service`** — the alert rules
reference that job name, so keep it (or update both).

The service serves metrics on its main port (default `443`), over TLS when
`TLS_CERT_FILE`/`TLS_KEY_FILE` are set. Adjust `scheme`/`tls_config` accordingly.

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

## 3. Import the dashboard

Grafana → **Dashboards → New → Import** → upload
`grafana/authz-service-dashboard.json`, then pick your Prometheus data source
(the dashboard exposes a `Data source` variable, so it is not pinned to a
specific instance).

Panels: allow/deny rates, decisions by reason, WAF outcomes, authz and WAF
latency percentiles (p50/p95/p99), resilience events + panics, goroutines, and
process memory.

## Metric reference

See [`../../docs/authz-service.md`](../../docs/authz-service.md#health--metrics)
for the full metric list and example PromQL.
