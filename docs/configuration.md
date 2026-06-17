# Configuration Reference

Two things are configured independently: the **Go authz-service** (a YAML config
file and/or environment variables) and the **Rust WASM filter** (JSON in the
Envoy config).

## authz-service — config sources & precedence

Resolved by `internal/config/config.go` (`Load(path)`) in three layers, lowest to
highest priority:

1. **Built-in defaults** (production-safe — the defaults in the table below).
2. **YAML config file** at `CONFIG_FILE` (default `/app/config/authz-config.yaml`),
   when it exists. Only the keys present in the file override the defaults; the
   file is **optional**. See [`authz-service/authz-config.example.yaml`](../authz-service/authz-config.example.yaml)
   for the full schema. Unknown keys, malformed YAML, or invalid values **fail
   startup** (fail fast rather than run silently-wrong).
3. **Environment variables** — any set variable overrides the file/default for
   that key (12-factor overrides; full backward compatibility with env-only
   deployments).

**Why a file:** env vars are baked into a container at *create* time, so changing
one needs `--force-recreate`. A mounted YAML file is read on startup, so a change
is just an edit + `docker restart` — no recreate. A **dynamic subset** goes
further and **hot-reloads with no restart at all** (see [Hot config reload](#hot-config-reload)).
In YAML, durations are Go duration strings (`10s`, `500ms`) or a bare number of
seconds, and byte sizes are human-readable (`1MiB`, `4MiB`) or raw bytes; the env
vars below accept the same forms (and bare-second ints like `WAF_TIMEOUT=5` still work).

### authz-service — environment variables (override layer)

The env-var names and semantics below are unchanged; each overrides the matching
YAML key / default when set.

| Variable              | Default                    | Description                                                                                   |
| --------------------- | -------------------------- | --------------------------------------------------------------------------------------------- |
| `PORT`                | `8443`                     | Main authorization server port.                                                               |
| `LOG_LEVEL`           | `info`                     | `debug` \| `info` \| `warn` \| `error`. Lower-cased on load.                                  |
| `READ_TIMEOUT`        | `10`                       | HTTP read timeout (seconds).                                                                  |
| `WRITE_TIMEOUT`       | `10`                       | HTTP write timeout (seconds).                                                                 |
| `SHUTDOWN_TIMEOUT`    | `15`                       | Graceful shutdown timeout (seconds).                                                          |
| `ENABLE_METRICS`      | `true`                     | Expose `GET /metrics` in **Prometheus exposition format** on a dedicated plain-HTTP listener (see authz-service docs). |
| `METRICS_PORT`        | `9090`                     | Dedicated plain-HTTP port for `GET /metrics` (only used when `ENABLE_METRICS=true`). Always plain HTTP, off the main authz/TLS port. |
| `FAIL_OPEN`           | `true`                     | `true` = allow all; `false` = delegate decision to the WAF.                                   |
| `ACCESS_LOG`          | `deny`                     | Which decisions to log: `deny` (denials **+ exemptions**), `all` (every decision), `off` (none). |
| `WAF_ENABLED`         | `false`                    | Enable WAF integration. With `FAIL_OPEN=false` **and** this `false`, all requests are denied. |
| `WAF_URL`             | `https://waf-service:8443` | WAF service base URL.                                                                         |
| `WAF_TIMEOUT`         | `5`                        | WAF request timeout (seconds).                                                                |
| `WAF_TLS_SKIP_VERIFY` | `false`                    | Skip WAF TLS verification — **dev only**, insecure.                                           |
| `WAF_MAX_CONCURRENCY` | `0`                        | Max in-flight WAF calls (`0` = unbounded). When reached, requests shed fast to the fail-open/closed verdict. |
| `WAF_BREAKER_ENABLED` | `true`                     | Circuit-break a failing WAF: short-circuit to the fallback verdict instead of waiting out the timeout. |
| `WAF_BREAKER_FAILURES`| `5`                        | Consecutive WAF failures before the breaker opens.                                            |
| `WAF_BREAKER_OPEN_SECS` | `5`                      | Seconds the breaker stays open before a half-open probe.                                       |
| `WAF_EXEMPT_PATHS`    | _(empty)_                  | Comma-separated paths that **skip WAF inspection** and are allowed directly (decision `exempt`). Matched against the request path and the canonical gRPC method (`X-Grpc-Path`). Replaces the YAML list when set. **Hot-reloadable.** |
| `CONFIG_RELOAD_ENABLED` | `true`                   | Poll the config file and hot-apply the dynamic subset without a restart.                       |
| `CONFIG_RELOAD_INTERVAL` | `10`                    | Config-file poll cadence (seconds; must be ≥ 1s).                                              |
| `MAX_HEADER_BYTES`    | `1048576`                  | Max request header size in bytes (1 MiB). Caps header memory-exhaustion attacks.             |
| `MAX_REQUEST_BODY_BYTES` | `4194304`               | Max request body size in bytes (4 MiB; `0` = unlimited). Far above the WASM 256 KiB cap.     |

Not in the `Config` struct but read directly in `main.go`:

| Variable          | Required? | Description                                                                                                                                     |
| ----------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `DESCRIPTOR_FILE` | **Yes**   | Path to the Protobuf descriptor set file. The service **exits** if unset or unreadable. Its base filename becomes the descriptor's served name. |
| `TLS_CERT_FILE`   | Optional  | TLS certificate. If set with `TLS_KEY_FILE`, both servers serve HTTPS (HTTP/2); otherwise plain HTTP.                                           |
| `TLS_KEY_FILE`    | Optional  | TLS private key (paired with `TLS_CERT_FILE`).                                                                                                  |
| `PPROF_ADDR`      | Optional  | If set (e.g. `127.0.0.1:6060`), starts a `net/http/pprof` profiling listener on that address. Bind to localhost — never expose it publicly.      |

### Logging

Read directly by the logger:

- **`LOG_FORMAT`** — `json` (structured, machine-parseable; **default**) or
  `console` (human-readable text; set `LOG_FORMAT=console` for local dev).
- **`LOG_ASYNC`** (default `true`), **`LOG_BUFFER_SIZE`** (default `5000`),
  **`LOG_DROP_ON_OVERFLOW`** (default `true`) — async ring-buffer logging.
- Access logging is controlled by `ACCESS_LOG` (above): denials **and exemptions**
  by default.

### WAF inspection exemption list

`waf.exempt_paths` (env `WAF_EXEMPT_PATHS`) lists request paths that **skip WAF
inspection** and are allowed directly. Use it to keep trusted methods flowing when
the WAF false-positives on them (e.g. a Radware `555` on a specific gRPC method)
without disabling inspection globally.

- **Matching** is exact, against **both** the request path (the `path` field in
  the access log) **and** the canonical gRPC method from the `X-Grpc-Path` header
  (e.g. `/pkg.Service/Method`). List either form — important because an
  HTTP-annotated gRPC method's `:path` is rewritten while `X-Grpc-Path` stays
  canonical. Both request- and response-direction subrequests for a listed method
  are exempted.
- **Auditability:** every exempted request is access-logged (decision `exempt`,
  at `warn`) regardless of `ACCESS_LOG` mode (unless `off`), and counted in
  `authz_requests_total{decision="allow",reason="waf_exempt"}`.
- Only applies when `fail_open: false` and `waf.enabled: true` (otherwise the WAF
  is not consulted anyway).

```yaml
waf:
  exempt_paths:
    - /uos.UniversalOrchestrationService/SendLogs
    - /uos.UniversalOrchestrationService/GetProfileCall
```

### Hot config reload

The service polls the config file (`reload.enabled`, default on;
`reload.interval`, default `10s`, min `1s`) and applies a **dynamic subset**
without a restart:

- `authorization.fail_open`
- `logging.level`
- `logging.access_log`
- `waf.exempt_paths`

Edit the mounted file and the change takes effect within one poll interval — no
`docker restart`, no recreate. Polling (not inotify) is used so reload is robust
across Docker bind mounts and Kubernetes ConfigMap symlink swaps. A reload that
fails to parse/validate is logged and the **current config is kept**. Any change
to a field outside the dynamic subset (ports, TLS, descriptor, async logger, WAF
client settings, `reload.*` itself) is detected and logged as **requiring a
restart** — it is not hot-applied.

### Go runtime tuning (containers)

- **`GOMAXPROCS`** is set automatically from the container's CPU quota at startup
  (via `automaxprocs`), so the Go scheduler matches the cgroup limit instead of
  the host core count. Set `GOMAXPROCS` explicitly only to override.
- **`GOMEMLIMIT`** (read natively by the Go runtime) should be set to a soft
  memory ceiling (e.g. `GOMEMLIMIT=450MiB` under a 512 MiB limit) so the GC runs
  before the container is OOM-killed.

## WASM filter — plugin JSON config

Passed to the filter through the Envoy `Wasm` filter `configuration` field and
parsed into `PluginConfig` (`wasm-plugin/src/config.rs`).

| Field                     | Default         | Description                                                                                                                                         |
| ------------------------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `descriptor_path`         | —               | Path the filter GETs to fetch the descriptor, e.g. `/descriptors/service.pb?format=base64`. **Required in fail-closed mode**; ignored in fail-open. |
| `ext_authz_cluster`       | `authz_cluster` | Envoy **cluster** name used for descriptor fetch and authz calls.                                                                                   |
| `authz_service_authority` | `authz-service` | `:authority` header sent on those calls — must match the service's DNS name / TLS cert CN.                                                          |
| `request_message_type`    | auto-detect     | Override the request message type instead of detecting it from the gRPC path.                                                                       |
| `response_message_type`   | auto-detect     | Override the response message type.                                                                                                                 |
| `authz_enabled`           | `false`         | Whether authorization runs. Must be consistent with `fail_open` (see below).                                                                        |
| `fail_open`               | `true`          | `true` = pass-through (no authz, no descriptor); `false` = strict authorization.                                                                    |
| `deny_on_uninspectable`   | `true`          | When a message can't be inspected (truncated frame, decode failure, unresolved descriptor, unsupported `grpc-encoding`, or a payload that won't decompress): `true` denies it (fail-closed), `false` allows it through. `gzip`/`deflate` frames **are** inspected (decompressed first); only unsupported codecs are uninspectable. |
| `max_authz_request_bytes` | `1048576` (1 MiB) | Per-message inspection cap. A message whose authz body exceeds this is denied (fail-closed) / allowed-uninspected (fail-open) — too large to inspect, never forwarded blind. `0` = default; hard-capped at the 16 MiB body limit. Raise for large streaming messages. |
| `max_parallel_authz`      | `50`            | Max in-flight authz calls per stream (messages dispatched per body callback). `0` = default. Tune to the authz-service/WAF capacity.                |
| `max_global_inflight_authz` | `128`         | Per-worker cap on total in-flight authz calls across all streams (soft cap; applies backpressure). `0` = default. Size so cap × worker count fits the authz cluster's circuit breakers. |
| `authz_timeout_ms`        | `5000`          | Per-message authz HTTP call timeout (ms). `0` = default. Lower (250–1000) in production so a slow WAF verdict doesn't stall a stream.                |
| `authz_direction`         | `request`       | Which direction(s) to inspect. `request` (default): decode/parse and forward **only** the client→server direction to the authz service; server→client responses pass through untouched (matches the legacy transcoder's request-only blocking). `both`: also inspect responses (must be set explicitly). Applies to gRPC, WebSocket, and REST/other. |
| `log_level`               | `info`          | `trace` \| `debug` \| `info` \| `warn`/`warning` \| `error` \| `critical`.                                                                          |

> **Note:** decoded gRPC messages are sent to the authz service/WAF as **canonical proto3 JSON** (camelCase fields, defaults omitted, 64-bit ints as strings, enums as names, `bytes` as base64, maps as objects) — the same shape Envoy's `grpc_json_transcoder` produces, so WAF rule tuning carries over from the legacy transcoding model.

### Production logging

Run both components at their defaults in production: `LOG_LEVEL=info` +
`ACCESS_LOG=deny` on the authz-service, `"log_level": "info"` on the plugin.
At `info` the consoles carry only significant events — startup/config, denials
(`AUTHZ DENY`), circuit-breaker transitions, and degraded-mode signals. All
healthy per-request detail (HTTP annotations, frame/body state, allow verdicts,
upstream gRPC error trailers) is at `debug` and costs nothing when disabled.

Plugin logs that fire **once per message or frame on a degraded path** — the
fail-open "Allowing" / fail-closed "Denying" lines during an authz outage, and
RFC 6455 violation warnings from a misbehaving WebSocket client — are
**sampled** so a sustained outage cannot flood the console at production RPS:
the 1st occurrence and every 100th (per call site, per worker) are logged at
their real severity with an `(occurrence #N, sampled 1/100)` suffix; the
suppressed occurrences are still emitted at `debug`. Metrics
(`wasm_authz_dispatch_failed_total`, allow/deny counters) count every event
regardless of sampling. The rate is the compile-time `LOG_SAMPLE_EVERY`
constant in `wasm-plugin/src/constants.rs`.

### Validation rules (enforced in `on_configure`)

An invalid combination returns `false`, which **stops the Envoy filter**:

| `fail_open` | Requires                                             | Behavior                                                                                      |
| ----------- | ---------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `true`      | `authz_enabled = false`                              | Pure pass-through. No descriptor is loaded (any `descriptor_path` is ignored with a warning). |
| `false`     | `authz_enabled = true` **and** `descriptor_path` set | Strict authorization. Descriptor fetched with retries; requests denied until it loads.        |

### Minimal fail-open (pass-through) example

```json
{ "fail_open": true, "authz_enabled": false, "log_level": "info" }
```

### Fail-closed (strict) example

```json
{
  "fail_open": false,
  "authz_enabled": true,
  "descriptor_path": "/descriptors/service.pb?format=base64",
  "ext_authz_cluster": "authz_cluster",
  "authz_service_authority": "authz-service",
  "log_level": "info"
}
```

### Envoy filter snippet

```yaml
http_filters:
  - name: envoy.filters.http.wasm
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
      config:
        name: "grpc_authz_filter"
        root_id: "grpc_authz_filter"
        vm_config:
          runtime: "envoy.wasm.runtime.v8"
          code:
            local:
              filename: "/etc/envoy/grpc_authz_filter.wasm"
        configuration:
          "@type": "type.googleapis.com/google.protobuf.StringValue"
          value: |
            {
              "fail_open": false,
              "authz_enabled": true,
              "descriptor_path": "/descriptors/service.pb?format=base64",
              "ext_authz_cluster": "authz_cluster",
              "authz_service_authority": "authz-service"
            }
```

You must also define an Envoy **cluster** named to match `ext_authz_cluster`
that routes to the authz-service (with TLS configured so SNI/Host match
`authz_service_authority`).

## Generating the descriptor set

```bash
protoc \
  --descriptor_set_out=service.pb \
  --include_imports \
  your_service.proto
```

Point `DESCRIPTOR_FILE` at `service.pb` on the authz-service, and set the
plugin's `descriptor_path` to `/descriptors/service.pb?format=base64`.

## Tunable constants (compile-time, `wasm-plugin/src/constants.rs`)

These are not runtime config but document the safety/perf envelope:

| Constant                              | Value     | Meaning                                          |
| ------------------------------------- | --------- | ------------------------------------------------ |
| `MAX_BODY_SIZE`                       | 16 MB     | Max request/response body.                       |
| `MAX_AUTHZ_REQUEST_SIZE`              | 256 KB    | Max authz request payload.                       |
| `MAX_AUTHZ_RESPONSE_SIZE`             | 64 KB     | Max authz response.                              |
| `MAX_BYTES_FIELD_SIZE`                | 64 KB     | Max Protobuf `bytes` field for base64.           |
| `MAX_ARRAY_ITEMS`                     | 1000      | Max items per repeated field.                    |
| `MAX_RECURSION_DEPTH`                 | 32        | Max message nesting depth.                       |
| `MAX_PATH_LENGTH` / `MAX_NAME_LENGTH` | 512 / 256 | Path / service-method name caps.                 |
| `AUTHZ_TIMEOUT_SECS`                  | 5         | authz HTTP call timeout.                         |
| `DEFAULT_MAX_RETRIES`                 | 8         | Descriptor fetch retries.                        |
| `DESCRIPTOR_FETCH_INITIAL_DELAY_SECS` | 3         | Delay before first descriptor fetch.             |
| `MAX_PARALLEL_AUTHZ`                  | 50        | Max concurrent authz calls (HTTP/2 multiplexed). |
| `GRPC_FRAME_HEADER_SIZE`              | 5         | 1-byte flag + 4-byte BE length.                  |
