# Architecture

## What this system does

A WAF that can inspect HTTP/1.1 but **not** HTTP/2, gRPC framing, or protobuf
bodies can't see modern gRPC traffic. This project bridges that gap: an Envoy
WASM filter intercepts every gRPC / REST / WebSocket message, **reconstructs it
as a clean HTTP/1.1 subrequest** (protobuf → JSON for gRPC), and asks a WAF —
via the `authz-service` — to allow or deny it. The verdict is enforced **in-line,
per message** (the stream pauses until the verdict; a deny terminates it).

See [objective-and-purpose.md](./objective-and-purpose.md) for the "why".

## Components

| Component | Language / target | Role |
| --- | --- | --- |
| **wasm-plugin** | Rust → `wasm32-wasip1` | Envoy HTTP filter — the **enforcement** layer. Decodes each message, reconstructs it as HTTP/1.1, dispatches the authz call, allows/denies. |
| **authz-service** | Go (HTTP) | The **decision** layer. Serves protobuf descriptors to the filter, forwards each subrequest to the WAF, maps the WAF status to a verdict, exposes health/metrics. |
| **WAF** (external) | any | The actual inspection/policy engine (Radware, F5, etc.). Sees clean HTTP/1.1. |

```mermaid
flowchart LR
  client["gRPC / REST / WS client"]
  subgraph envoy["Envoy proxy"]
    filter["WASM filter<br/>grpc_authz_filter.wasm"]
  end
  authz["authz-service<br/>:8443"]
  waf["WAF"]
  backend["gRPC / web backend"]

  client -- "TLS (h2 / h1.1)" --> filter
  filter -- "① per-message subrequest<br/>(reconstructed HTTP/1.1)" --> authz
  authz -- "② forward" --> waf
  waf -- "③ allow / deny" --> authz
  authz -- "④ verdict" --> filter
  filter -- "⑤ if allowed, forward original message" --> backend
```

The filter reaches the authz-service through an Envoy **cluster**
(`ext_authz_cluster`, default `authz_cluster`) with an explicit `:authority`
header (`authz_service_authority`, default `authz-service`). Routing/TLS are the
cluster's job — the filter never hardcodes a URL.

## Traffic the filter handles

Every message of every type is reconstructed faithfully and authorized in-line —
nothing is passed through uninspected.

| Type | Detected by | Reconstructed as | Per-message authz |
| --- | --- | --- | --- |
| **gRPC** (unary, server/client/bidirectional streaming) | content-type `application/grpc` + protobuf descriptor | each protobuf frame → **JSON** body; gRPC path (or its `google.api.http` annotation) as `:path`; `content-type: application/json` | every request **and** response message |
| **REST / JSON / HTML** | non-gRPC HTTP | original **raw body** forwarded as-is; original `:method`/`:path`/headers preserved | every request and response |
| **WebSocket** | `Upgrade: websocket` (101) | each RFC 6455 data frame's payload (reassembled if fragmented); `x-websocket-opcode` metadata | every frame, both directions |

The filter stamps protocol metadata on the subrequest so the WAF (and the
authz-service metrics) can attribute it: `x-grpc-type`, `x-grpc-direction`,
`x-grpc-path` for gRPC; `x-authz-traffic-type: non_grpc | websocket` otherwise;
`x-waf-inspection: true` on all of them.

## Startup: descriptor distribution

The filter needs the protobuf `FileDescriptorSet` to decode gRPC messages. It
fetches it from the authz-service at startup (so any gRPC service works without
recompiling the filter).

```mermaid
sequenceDiagram
  participant F as WASM filter (root context)
  participant A as authz-service
  Note over F: on_configure (fail-closed) arms a tick timer
  F->>A: on_tick — GET /descriptors/<name>?format=base64<br/>(via ext_authz_cluster, explicit :authority)
  A-->>F: 200 { name, data: <base64>, size_bytes }
  Note over F: base64 → DescriptorPool::decode<br/>store as Arc<DescriptorPool>, shared by all workers
```

Fetch is retried with exponential backoff (initial 3 s, up to 8 retries,
`2^n` s). The pool is an `Arc<DescriptorPool>` cloned by reference into every
per-request context (cheap; no copy per request).

## Per-message authorization

```mermaid
sequenceDiagram
  participant C as Client
  participant E as Envoy + WASM filter
  participant A as authz-service
  participant W as WAF
  C->>E: message N
  Note over E: decode → reconstruct HTTP/1.1 subrequest<br/>(gRPC: protobuf → JSON)
  E->>A: subrequest (x-waf-inspection: true)
  Note over E: Action::Pause — message held
  A->>W: forward subrequest
  W-->>A: 200 (allow) / 403 (deny)
  A-->>E: { "allowed": bool, "reason": str }
  alt allowed
    E->>E: resume → forward original message to backend
  else denied
    E-->>C: terminate (gRPC: grpc-status 7 / REST: 403)
  end
```

Concurrent in-flight messages are dispatched in **parallel** (HTTP/2 multiplexed
to the authz cluster, capped by `max_parallel_authz`, default 50), so latency ≈
the slowest authz round-trip in the batch, not the sum.

## WAF integration: two models

The authz-service decides on the WAF's **status** (`2xx/3xx → allow`,
`4xx/5xx → deny`). How approved traffic flows back depends on the WAF type:

- **Out-of-band (ext_authz):** the WAF returns `200`/`403` directly. Simplest.
- **Inline:** the WAF *proxies* approved traffic onward (it sits in the data
  path). It re-injects the approved subrequest into Envoy carrying
  `X-WAF-Inspection: true`; Envoy answers that route with a `direct_response: 200`
  (with the filter **disabled** on that route, so it never loops). That 200 is
  relayed back up to the authz-service as the allow verdict.

```mermaid
flowchart LR
  F["WASM filter"] -->|subrequest| A["authz-service :8443"]
  A -->|forward| W["inline WAF"]
  W -->|deny: 403| A
  W -. "allow: proxy_pass<br/>(X-WAF-Inspection: true)" .-> E["Envoy route"]
  E -. "direct_response 200<br/>(filter disabled)" .-> W
```

Envoy answering the re-injected route with `direct_response: 200` keeps the hop
count minimal. See [authz-service.md](./authz-service.md).

## Operating modes

Chosen by config, validated at startup on both sides.

| Mode | Filter | authz-service |
| --- | --- | --- |
| **Fail-open** (pass-through) | `fail_open=true` ⇒ `authz_enabled=false`; no descriptor, no authz | `FAIL_OPEN=true` → every call returns `allowed:true` |
| **Fail-closed** (strict) | `fail_open=false` ⇒ `authz_enabled=true` + a `descriptor_path` | `FAIL_OPEN=false` → delegate to the WAF; deny if the WAF is unreachable |

`deny_on_uninspectable` (filter, default **true**) denies a message that can't be
decoded/inspected (decode failure, missing descriptor, oversized) rather than
letting it through uninspected.

## Observability

Both layers expose Prometheus metrics that **nest** — so a per-message slowdown
can be localized (filter ⊃ authz handler ⊃ WAF call):

- **Filter** (Envoy `/stats/prometheus`): `wasm_authz_allowed_<proto>_total` and `..._denied_<proto>_total` where `<proto>` ∈ {`grpc_unary`, `grpc_client_stream`, `grpc_server_stream`, `grpc_bidi_stream`, `websocket`, `rest_json`, `others`}, plus `wasm_authz_dispatch_failed_total`, `wasm_authz_uninspectable_denied_total`, `wasm_authz_latency_ms` (histogram).
- **authz-service** (`/metrics`): `authz_requests_total{decision,proto,reason}` and `authz_request_duration_seconds{decision,proto}` where `proto` ∈ {`grpc`, `websocket`, `json`, `other`} (coarse — no gRPC sub-types here), `authz_operation_state{mode="fail-open"|"fail-close"}`, `waf_requests_total{result}`, `waf_request_duration_seconds{result}`, `waf_requests_timed_out`, `waf_inflight_requests`, `waf_circuit_breaker_state`.

Grafana dashboards: `deploy/observability/grafana/`.

## Performance & safety characteristics

- **Parallel, non-blocking authz** over HTTP/2 multiplexing (`max_parallel_authz`).
- **Buffer reuse** + per-protocol hot-path allocation cuts (see [wasm-plugin.md](./wasm-plugin.md)).
- **Timeouts:** authz call 5 s (`AUTHZ_TIMEOUT_SECS`).
- **DoS limits:** body ≤ 16 MB, authz request ≤ 256 KB, JSON recursion ≤ 32, ≤ 1000 repeated items, path ≤ 512 / name ≤ 256 bytes; WebSocket reassembly capped.
- **Overflow-safe framing:** gRPC/WebSocket length fields use checked arithmetic (wasm32 is 32-bit), so crafted lengths can't overflow/panic.
- **authz-service:** concurrency limiter + circuit breaker around the WAF; readiness reflects WAF-breaker state; atomic-counter metrics; graceful shutdown.
