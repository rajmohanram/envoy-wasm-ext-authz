# authz-service (Go) — Implementation Details

A dependency-light HTTP service (Go 1.26) built on a handful of well-established
libraries: `zerolog` (logging), `automaxprocs` (container CPU-quota awareness),
`gobreaker` (WAF circuit breaker), `golang.org/x/sync` (concurrency limiter), and
`prometheus/client_golang` (metrics). It acts as the control + decision plane for
the WASM filter. It:

1. **Serves Protobuf descriptors** to the plugin (`/descriptors`).
2. **Renders allow/deny decisions** on `/authorize` — either fail-open
   (allow-all) or by reverse-proxying to a WAF.
3. Exposes **health** and optional **metrics** endpoints.

It runs as a **reverse proxy**: it accepts authorization requests on _any_ path
(the catch-all `/` route), because Envoy forwards the original request path.

## Module map

| Path                            | Responsibility                                                                                                                                  |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `cmd/server/main.go`            | Entry point. Loads config, logger, metrics, WAF client, descriptor store; wires routes; starts **two** HTTP servers; handles graceful shutdown. |
| `internal/config/config.go`     | `Config` struct + `Load(path)`: defaults < YAML file (`CONFIG_FILE`, optional) < env overrides. Fails fast on a malformed file or invalid value. See [configuration.md](./configuration.md).                                                    |
| `internal/handlers/handlers.go` | `AuthzHandler`, `HealthHandler`, `MetricsHandler`, `DescriptorHandler` wiring.                                               |
| `internal/waf/client.go`        | HTTP client to the WAF; streaming reverse-proxy of requests; `IsAllowed(status)` decision mapping.                                              |
| `internal/descriptors/store.go` | Thread-safe in-memory descriptor store (`sync.RWMutex`), loaded from a file at startup.                                                         |
| `internal/metrics/metrics.go`   | Prometheus instrumentation (counters, latency histograms, WAF gauges) on a private registry; serves the `/metrics` exposition.                   |
| `internal/logger/logger.go`     | Leveled structured logging (debug/info/warn/error) with PII/sensitive-header masking.                                                           |
| `internal/middleware/`          | Panic-recovery middleware (the _only_ middleware — KISS; other concerns left to Envoy).                                                         |
| `internal/utils/`               | Env parsing helpers, sensitive-header detection, masking.                                                                                       |
| `internal/types/`               | Shared types (e.g. `AuthzResponse`).                                                                                                            |

## HTTP servers

`main.go` always starts the main authorization server, and **optionally** the
metrics server (the main server runs health + panic-recovery middleware):

| Server | Default port | Enabled | Routes |
| --- | --- | --- | --- |
| **Main / authorization** | `:8443` (`PORT`) | always | `ANY /*` → authz, `GET /health[/live\|/ready]`, `GET /descriptors[/:id]` |
| **Metrics** | `:9090` (`METRICS_PORT`) | `ENABLE_METRICS=true` (**default on**) | `GET /metrics` → Prometheus exposition. **Always plain HTTP**, regardless of the main server's TLS — keeps metrics off the public authz/TLS port for internal scrapers. |

TLS is enabled (with HTTP/2) when both `TLS_CERT_FILE` and `TLS_KEY_FILE` are
set; otherwise it serves plain HTTP. Shutdown is graceful with a configurable
timeout, and final metrics are printed if metrics are enabled.

## Startup requirement: the descriptor file

`DESCRIPTOR_FILE` is **mandatory** — if unset, or if the file can't be loaded,
the service logs an error and exits (`os.Exit(1)`). The file is read into the
in-memory `Store`, keyed by its base filename; that name is what the plugin
requests via `/descriptors/<name>`.

## The `/authorize` decision (`AuthzHandler`)

The catch-all `/` route forwards everything except the reserved utility paths
(`/health`, `/descriptors*`) to `AuthzHandler` (`/metrics` lives on its own
listener, not the main port). The decision logic
(`authorize`) is intentionally simple:

```
if FAIL_OPEN:                 → allow,  "Allow-all mode (fail_open=true)"
elif not WAF_ENABLED:         → deny,   "WAF not enabled (fail_open=false)"
else:                         → callWAF(request)   # status code decides
```

`callWAF` appends the caller IP to the `X-Forwarded-For` chain
(client → envoy → authz → waf), then forwards the request to the WAF via
`waf.Client.Decide`: the body is **streamed** (not buffered), only the status
code is read (the response body is drained, bounded, for keep-alive reuse), and
the inbound request **context is propagated** so a cancelled caller cancels the
WAF call. `waf.IsAllowed(status)` maps the status to allow/deny.

**Resilience (`waf.Client`):** an optional concurrency limiter
(`WAF_MAX_CONCURRENCY`) sheds load fast when saturated, and a circuit breaker
(`WAF_BREAKER_*`, `gobreaker`) short-circuits to the fallback when the WAF is
failing — instead of every request waiting out the timeout. In all
not-consulted cases (overloaded, circuit-open, transport error) the verdict
follows the `failOpen` posture; only the reason text differs. A WAF 4xx/5xx is a
valid **deny** verdict, not a breaker failure — only transport failures trip it.

Response shape (`types.AuthzResponse`, always HTTP 200):

```json
{ "allowed": true, "reason": "Allow-all mode (fail_open=true)" }
```

Fixed-text decisions are served from a pre-marshaled response cache (byte-identical
output, no per-request JSON encoding). Every decision records metrics
(allowed/denied + latency). Access logging is consolidated to one line and
**logs denials only by default** (`ACCESS_LOG=deny|all|off`); headers are logged
only at debug level, with sensitive headers masked.

### Access-log format

By default (`LOG_FORMAT=json`) the access log is **field-level** (queryable in
log aggregators); with `LOG_FORMAT=console` it is the human-readable single line.
Denials log at `warn`, allows at `info`. JSON fields:

| Field | Meaning |
| --- | --- |
| `event` | Always `authz_decision` — stable key to select all access logs. |
| `decision` | `allow` or `deny`. |
| `method`, `path` | HTTP method and gRPC path (`/package.Service/Method`). |
| `peer` | Immediate caller (Envoy) `RemoteAddr`. |
| `xff` | `X-Forwarded-For` chain (real client → proxies), if present. |
| `reason` | Decision reason; for denials mirrors the WAF/fallback cause. Pairs with the `authz_requests_total` metric `reason` label. |
| `duration_ms` | Handler latency in milliseconds. |
| `level`, `time`, `message` | zerolog standard fields (`message` is `authz allow`/`authz deny`). |

```json
{"level":"warn","time":"2026-06-03T12:34:56Z","message":"authz deny","event":"authz_decision",
 "decision":"deny","method":"POST","path":"/pkg.Svc/Method","peer":"10.0.0.5:54321",
 "reason":"WAF decision: 403","duration_ms":3.1}
```

## The `/descriptors` endpoints (`DescriptorHandler`)

```
GET /descriptors                          → { "descriptors": [...names], "count": N }
GET /descriptors/<name>                   → binary descriptor (application/octet-stream)
GET /descriptors/<name>?format=base64     → { "name", "data": <base64>, "size_bytes" }
```

The WASM plugin uses the **`?format=base64`** form; the `data` field is what it
base64-decodes into its `DescriptorPool`. Only `GET` is allowed.

## Health & metrics

- `GET /health` → liveness alias (backward compatible) →
  `{ "status": "healthy", "timestamp": <unix>, "service": "grpc-authz-service", "version": "<build version>" }`.
  The `version` is the release-stamped build version (see
  [releasing.md](./releasing.md)) — handy for confirming what is deployed.
- `GET /health/live` → **liveness** (process is up; always 200).
- `GET /health/ready` → **readiness** (200 `{"status":"ready"}` / 503
  `{"status":"not_ready",...}`). In fail-closed mode it reports not-ready while
  the WAF circuit breaker is open, so orchestrators route traffic away from a
  node that can currently only deny. Use this for the k8s readiness probe.
- `GET /metrics` (on the dedicated plain-HTTP metrics port, default `:9090`, when
  `ENABLE_METRICS=true`) → **Prometheus exposition** (`prometheus/client_golang`).
  Low-cardinality, operator-focused series plus the standard Go runtime and
  process collectors:

  | Metric | Type | Labels | Meaning |
  | --- | --- | --- | --- |
  | `authz_requests_total` | counter | `decision`, `proto`, `reason` | Final verdicts returned to Envoy (allow/deny) by coarse traffic class (`grpc`/`websocket`/`json`/`other`, from the filter's headers and content-type) and reason category (`allow_all`, `waf_allow`, `waf_deny`, `waf_disabled`, `waf_unavailable`, `waf_overloaded`, `waf_circuit_open`). `proto` is intentionally coarse — gRPC streaming sub-types live in the filter's own metrics. |
  | `authz_request_duration_seconds` | histogram | `decision`, `proto` | Handler latency (Envoy-facing), per traffic class. p50/p95/p99 via PromQL. |
  | `authz_operation_state` | gauge | `mode` | Operating posture: `{mode="fail-open"}`/`{mode="fail-close"}`, the active mode `1` and the other `0`. Set once at startup. |
  | `authz_panics_total` | counter | — | Recovered handler panics. |
  | `waf_requests_total` | counter | `result` | WAF outcomes: `allow`, `deny`, `error`, `shed`, `circuit_open`. |
  | `waf_request_duration_seconds` | histogram | `result` | WAF call latency (authz→WAF), for calls that reached the WAF. |
  | `waf_requests_timed_out` | counter | — | WAF calls that failed due to a timeout — a drill-down subset of `waf_requests_total{result="error"}`. |
  | `waf_inflight_requests` | gauge | — | In-flight WAF calls (when WAF enabled). |
  | `waf_circuit_breaker_state` | gauge | — | `0` closed / `1` half-open / `2` open. |

  Latency percentiles come from the histograms (e.g.
  `histogram_quantile(0.99, rate(authz_request_duration_seconds_bucket[5m]))`),
  replacing the previous running-average JSON snapshot.

## Design notes

- **KISS / Envoy-first:** only panic-recovery middleware lives here. Rate
  limiting, request IDs, logging fan-out, routing and TLS termination are
  expected to be handled by Envoy.
- **Decision broker, not a rule engine:** this service does not encode
  authorization _policy_; it either fails open or hands the verdict to the WAF.
  (Older READMEs describing a built-in "rule engine" are out of date relative to
  this reverse-proxy implementation.)
- **Thread-safety:** the descriptor store uses `sync.RWMutex` optimized for many
  concurrent reads; writes happen only at startup.
