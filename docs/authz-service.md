# authz-service (Go) — Implementation Details

A small, dependency-light HTTP service (Go 1.26; runtime deps are `zerolog` for
logging and `automaxprocs` for container CPU-quota awareness) that acts as the
control + decision plane for the WASM filter. It:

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
| `internal/config/config.go`     | `Config` struct + `Load()` from environment variables (never fails; falls back to defaults).                                                    |
| `internal/handlers/handlers.go` | `AuthzHandler`, `HealthHandler`, `MetricsHandler`, `DescriptorHandler`, `WafProxyHandler` wiring.                                               |
| `internal/waf/client.go`        | HTTP client to the WAF; streaming reverse-proxy of requests; `IsAllowed(status)` decision mapping.                                              |
| `internal/descriptors/store.go` | Thread-safe in-memory descriptor store (`sync.RWMutex`), loaded from a file at startup.                                                         |
| `internal/metrics/metrics.go`   | Atomic counters: totals, allow/deny/error, latency, throughput, uptime.                                                                         |
| `internal/logger/logger.go`     | Leveled structured logging (debug/info/warn/error) with PII/sensitive-header masking.                                                           |
| `internal/middleware/`          | Panic-recovery middleware (the _only_ middleware — KISS; other concerns left to Envoy).                                                         |
| `internal/utils/`               | Env parsing helpers, sensitive-header detection, masking.                                                                                       |
| `internal/types/`               | Shared types (e.g. `AuthzResponse`).                                                                                                            |

## Two HTTP servers

`main.go` starts two listeners (both share health + panic-recovery middleware):

| Server                   | Default port               | Routes                                                                                                             |
| ------------------------ | -------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| **Main / authorization** | `:443` (`PORT`)            | `ANY /*` → authz, `GET /health`, `GET /descriptors`, `GET /descriptors/:id`, `GET /metrics` (if enabled)           |
| **WAF proxy**            | `:8443` (`WAF_PROXY_PORT`) | `GET /health`, `ANY /*` → WAF-proxy handler (receives WAF-inspected traffic carrying an `X-WAF-Inspection` header) |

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
(`/health`, `/metrics`, `/descriptors*`) to `AuthzHandler`. The decision logic
(`authorize`) is intentionally simple:

```
if FAIL_OPEN:                 → allow,  "Allow-all mode (fail_open=true)"
elif not WAF_ENABLED:         → deny,   "WAF not enabled (fail_open=false)"
else:                         → callWAF(request)   # status code decides
```

`callWAF` appends the caller IP to the `X-Forwarded-For` chain
(client → envoy → authz → waf), then **streams** the request to the WAF via a
zero-copy reverse proxy, capturing the WAF's HTTP status code. `waf.IsAllowed(status)`
maps that to allow/deny. If the WAF call errors, it falls back to the service's
own `failOpen` flag.

Response shape (`types.AuthzResponse`, always HTTP 200):

```json
{ "allowed": true, "reason": "Allow-all mode (fail_open=true)" }
```

Every decision records metrics (allowed/denied + latency) and is logged with the
client IP chain. Headers are logged only when debug is enabled, with sensitive
headers masked.

## The `/descriptors` endpoints (`DescriptorHandler`)

```
GET /descriptors                          → { "descriptors": [...names], "count": N }
GET /descriptors/<name>                   → binary descriptor (application/octet-stream)
GET /descriptors/<name>?format=base64     → { "name", "data": <base64>, "size_bytes" }
```

The WASM plugin uses the **`?format=base64`** form; the `data` field is what it
base64-decodes into its `DescriptorPool`. Only `GET` is allowed.

## Health & metrics

- `GET /health` → `{ "status": "healthy", "timestamp": <unix>, "service": "grpc-authz-service" }`.
- `GET /metrics` (only when `ENABLE_METRICS=true`) → atomic-counter snapshot:
  total requests, allowed/denied/error counts, allow/deny rate, average latency,
  uptime, requests/sec. Counters are atomic to avoid lock contention on the hot
  path.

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
