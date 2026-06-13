# WASM Plugin (Rust) — Implementation Details

The plugin is an Envoy HTTP filter written in Rust against the
[`proxy-wasm`](https://github.com/proxy-wasm/proxy-wasm-rust-sdk) SDK and
compiled to `wasm32-wasip1`. It intercepts **gRPC, REST/JSON, and WebSocket**
traffic, reconstructs each message as a clean HTTP/1.1 subrequest (for gRPC:
decode reflectively against a runtime-loaded Protobuf descriptor pool, then
protobuf → JSON), and enforces the allow/deny verdict the authz-service returns —
per message, in-line. See [architecture.md](./architecture.md) for the flow.

## Crate & build profile

`wasm-plugin/Cargo.toml`:

```toml
[lib]
crate-type = ["cdylib"]          # produces a .wasm module

[dependencies]
proxy-wasm    = "0.2.5"          # Envoy WASM ABI
log           = "0.4"
prost-reflect = "0.16"           # dynamic Protobuf decode ⭐
serde / serde_json = "1.0"       # config + message-to-JSON
base64        = "0.22"           # descriptor decoding

[profile.release]
opt-level = "z"  # size
lto = true
codegen-units = 1
strip = true     # ~0.5 MB stripped binary
```

## Module map

| Path                                        | Responsibility                                                                                                                                                                     |
| ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/lib.rs`                                | Entry point. `proxy_wasm::main!` macro registers the root context (`GrpcAuthzRoot`).                                                                                               |
| `src/config.rs`                             | Plugin config parsing (`PluginConfig`), root context (`GrpcAuthzRoot`), descriptor lifecycle (`on_configure` / `on_tick` / `on_http_call_response`), per-request context creation. |
| `src/types.rs`                              | Core structs — notably `GrpcAuthzFilter` (the per-request HTTP context) and its state.                                                                                             |
| `src/context.rs`                            | The largest module: implements the `HttpContext` trait — request/response header & body hooks, frame buffering, the main interception logic.                                       |
| `src/authz/mod.rs`                          | Authorization submodule index.                                                                                                                                                     |
| `src/authz/common.rs`                       | Shared authz helpers: builds authz headers, the `dispatch_authz_call` internal, response handling, validation, PII masking.                                                        |
| `src/authz/request.rs`                      | `call_authz()` (with message body) and `call_authz_no_message()` (headers only).                                                                                                   |
| `src/authz/response.rs`                     | Single-call response/verdict handling (`handle_authz_response`); identifies the request in deny logs (`authz_subject`).                                                            |
| `src/authz/non_grpc.rs`                     | **REST/JSON authorization** — forwards the raw request/response body to the WAF with `x-original-*` + client headers preserved (request **and** response).                          |
| `src/authz/websocket.rs` + `src/websocket/` | **WebSocket frame authorization** — RFC 6455 parsing, fragment reassembly, per-frame authz (both directions).                                                                       |
| `src/handlers/`                             | Parallel (streaming) decode + dispatch handlers, shared header helpers.                                                                                                            |
| `src/metrics.rs`                            | Envoy custom stats via the proxy-wasm metric API (`wasm_authz_*`).                                                                                                                  |
| `src/utils.rs`                              | Frame parsing (`parse_grpc_frames`), gRPC method/type detection from the path, `DynamicMessage` → JSON, base64, Google API HTTP-annotation extraction.                              |
| `src/constants.rs`                          | All magic numbers (sizes, timeouts, retry counts, frame header size).                                                                                                              |

## Plugin configuration (`PluginConfig`)

Parsed from the JSON string Envoy passes to the filter (`src/config.rs`):

```rust
struct PluginConfig {
    descriptor_path: Option<String>,          // e.g. "/descriptors/service.pb?format=base64"
    ext_authz_cluster: Option<String>,        // Envoy cluster (default "authz_cluster")
    authz_service_authority: Option<String>,  // :authority header (default "authz-service")
    request_message_type: Option<String>,     // optional override; else auto-detect
    response_message_type: Option<String>,    // optional override; else auto-detect
    authz_enabled: Option<bool>,
    fail_open: Option<bool>,                   // default true
    deny_on_uninspectable: Option<bool>,       // default true: deny if a message can't be inspected
    max_parallel_authz: Option<usize>,         // in-flight authz cap per stream (default 50)
    max_global_inflight_authz: Option<usize>,  // in-flight authz cap per Envoy worker, across ALL streams (default 128)
    authz_timeout_ms: Option<u64>,             // per-message authz call timeout in ms (default 5000; lower in prod, e.g. 250–1000)
    log_level: Option<String>,
}
```

### Config validation (`on_configure`)

The relationship between `fail_open` and `authz_enabled` is strictly validated;
an invalid combination returns `false`, which tells Envoy to **stop** the filter:

- `fail_open = true` ⇒ `authz_enabled` **must** be `false`. Pure pass-through; no
  descriptor is loaded (a provided `descriptor_path` is ignored with a warning).
- `fail_open = false` ⇒ `authz_enabled` **must** be `true` **and**
  `descriptor_path` **must** be set. Strict mode; the descriptor is fetched and
  `descriptor_load_failed` starts `true` until a successful load.

## Root context lifecycle (`GrpcAuthzRoot`)

```
on_vm_start          → log start
on_configure         → parse + validate config; in fail-closed mode arm a tick timer
on_tick              → dispatch_http_call(GET descriptor) via ext_authz_cluster
                       with explicit :authority; retry w/ backoff on dispatch error
on_http_call_response→ parse JSON { "data": "<base64>" } → base64 decode →
                       DescriptorPool::decode → store Some(Arc<DescriptorPool>)
create_http_context  → build a fresh GrpcAuthzFilter, cloning the Arc pool by ref
```

Descriptor-fetch resilience (from `constants.rs`): `DEFAULT_MAX_RETRIES = 8`,
`DESCRIPTOR_FETCH_INITIAL_DELAY_SECS = 3`, backoff `2^retry` seconds. Why an
explicit `:authority`? Envoy's `dispatch_http_call` does **not** derive it from
the cluster; it's needed for TLS SNI, Host validation, and hostname verification —
so it must be the real DNS name (default `authz-service`), not the cluster name.

## Per-request context (`GrpcAuthzFilter`)

Created per HTTP request via `create_http_context`. Holds, among other state:

- Buffers: `request_body` (+offset), `response_buffer`, reusable `json_buffer`
  and `authz_request_buffer`.
- Schema: `descriptor_pool: Option<Arc<DescriptorPool>>`, resolved
  `request_message_type` / `response_message_type`, `grpc_method_type`,
  `grpc_service_path`, `auto_detected_types`.
- Decision state: `authz_enabled`, `fail_open`, `descriptor_load_failed`,
  `pending_authz` map, allowed/denied counters.
- Caches: `cached_request_descriptor`, `cached_response_descriptor`,
  `cached_service_method`, `cached_http_method`, `cached_http_path`.
- Header forwarding + storage, and WebSocket tracking fields.

## Traffic types handled

`context.rs` routes each request to one of three authorization paths based on
what it detects in `on_http_request_headers`. **All three authorize every
message in-line** — nothing is passed through uninspected.

```mermaid
flowchart TD
  req["incoming request"] --> ws{"Upgrade: websocket?"}
  ws -- yes --> wsp["WebSocket path<br/>authz/websocket.rs"]
  ws -- no --> grpc{"content-type<br/>application/grpc?"}
  grpc -- yes --> grpcp["gRPC path<br/>context.rs + handlers/"]
  grpc -- no --> restp["REST path<br/>authz/non_grpc.rs"]
```

| Path | What is authorized | Subrequest body | Subrequest headers |
| --- | --- | --- | --- |
| **gRPC** | each protobuf frame (unary + all streaming kinds), request **and** response | protobuf → **JSON** | `:path` = annotation path or gRPC path; `content-type: application/json`; `x-grpc-type/-direction/-path`; client headers forwarded |
| **REST** | the raw request/response body | original bytes, unchanged | original `:method/:path/content-type`; `x-original-*` metadata; `x-authz-traffic-type: non_grpc`; client headers forwarded |
| **WebSocket** | each RFC 6455 data frame (reassembled if fragmented), both directions | the frame payload | `content-type` by opcode; `x-websocket-opcode`; `x-authz-traffic-type: websocket` |

The reconstructed subrequest is **byte-faithful** to the original traffic so the
WAF doesn't false-flag genuine clients — locked by snapshot tests
(`authz_subrequest_tests`, `non_grpc_subrequest_tests`, `ws_subrequest_tests`).
Streaming uses an incremental parse + drain (`parse_grpc_frames`) so messages are
authorized one at a time rather than buffering the whole stream.

## Message decoding & type detection (gRPC)

1. From the gRPC path `/package.Service/Method`, the filter locates the method in
   the `DescriptorPool` and reads its input/output message types and RPC kind
   (`utils.rs`). This is the **auto-detection** path; explicit
   `request_message_type` / `response_message_type` override it.
2. Each gRPC frame (`[flag][BE length][payload]`) is decoded into a
   `prost_reflect::DynamicMessage` against the resolved message descriptor.
3. The message is rendered to JSON (`dynamic_message_to_json_string`) with safety
   caps: recursion depth ≤ 32, ≤ 1000 repeated items, ≤ 64 KB bytes fields.
4. If the message carries a Google API HTTP annotation (extension
   `72295728`), the filter extracts the annotated HTTP method/path to attach to
   the authz request.

## Calling the authz-service

`src/authz/request.rs` + `common.rs`:

- `call_authz(message)` — converts the message to JSON and dispatches an authz
  HTTP call with the JSON body plus forwarded request headers.
- `call_authz_no_message()` — sends `{}` as the body for header-only
  authorization (empty/incomplete bodies, header-based policy, or
  authorize-before-read on streams).
- Both return `Action::Pause` while the decision is pending (the request/response
  is held), or `Action::Continue` when authz is disabled / fails open.
- The decision JSON `{ "allowed": bool, "reason": string }` is handled in
  `handle_authz_response`: allow → resume; deny → terminate with an error.

Size guards before dispatch: authz request ≤ 256 KB (`MAX_AUTHZ_REQUEST_SIZE`),
authz response ≤ 64 KB (`MAX_AUTHZ_RESPONSE_SIZE`), 5s timeout
(`AUTHZ_TIMEOUT_SECS`), up to 50 parallel authz calls (`MAX_PARALLEL_AUTHZ`).

## Metrics (`src/metrics.rs`)

Now that filter logging is minimized for production, the filter emits Envoy
custom stats via the proxy-wasm metric API (defined once per VM, cached in a
`thread_local`). They surface as `wasm_authz_*` on Envoy's `/stats/prometheus`
(proxy-wasm metrics are flat, so the protocol dimension is separate named
series):

| Metric | Type | Meaning |
| --- | --- | --- |
| `wasm_authz_allowed_<proto>_total` | counter | messages allowed + forwarded, per traffic class |
| `wasm_authz_denied_<proto>_total` | counter | messages denied by the WAF, per traffic class |
| `wasm_authz_allowed_total` | counter | all messages allowed (protocol-agnostic grand total) |
| `wasm_authz_denied_total` | counter | all messages denied (protocol-agnostic grand total) |
| `wasm_authz_dispatch_failed_total` | counter | WAF/authz unreachable |
| `wasm_authz_uninspectable_denied_total` | counter | denied because the message couldn't be inspected (umbrella) |
| `wasm_authz_uninspectable_<reason>_total` | counter | per-reason breakdown of the above: `frame_incomplete`, `decode_failed`, `descriptor_unavailable`, `unknown_codec`, `decompress_failed`. Use it to tell a stale descriptor (operator fix) from a client on an unsupported codec (real demand) or proto drift |
| `wasm_authz_latency_ms` | histogram | per-message authz round-trip (dispatch → verdict) |
| `wasm_authz_inflight` | gauge | in-flight authz calls in this worker's VM |
| `wasm_authz_throttled_total` | counter | per-callback batches shrunk by the global in-flight budget (`max_global_inflight_authz`) — the authz path is saturated and backpressure is active |
| `wasm_authz_mode_fail_close` | gauge | `1` when the filter is operating fail-closed, else `0` (set once at config time, per worker) |
| `wasm_authz_mode_fail_open` | gauge | `1` when the filter is operating fail-open, else `0` (mutually exclusive with the above) |

`<proto>` is the traffic class (classified by `GrpcAuthzFilter::message_proto`):
`grpc_unary`, `grpc_client_stream`, `grpc_server_stream`, `grpc_bidi_stream`,
`websocket`, `rest_json` (non-gRPC body whose `content-type` contains "json"),
or `others` (any other non-gRPC body). The all-gRPC or any-protocol total is the
PromQL sum (e.g. `sum(rate(wasm_authz_allowed_grpc_.+_total[…]))`). The latency
histogram is the **outer** band that contains the authz-service handler and
WAF-call latencies.

## Failure behavior

- **Descriptor load fails** → retried with exponential backoff (2^attempt
  seconds, max 8 attempts), whether the failure was the dispatch itself or a bad
  response (empty body / JSON / base64 / decode). After retries are exhausted:
  fail-open mode warns and continues in pass-through; fail-closed mode denies
  all requests until a successful load (logged as CRITICAL).
- **authz call fails / times out** → counted as `wasm_authz_dispatch_failed_total`
  and governed by the context's `fail_open` flag.
- **Message can't be inspected** (truncated frame, decode failure, missing
  descriptor, unsupported codec, or a payload that won't decompress) →
  `deny_on_uninspectable` decides (default deny); counted as
  `wasm_authz_uninspectable_denied_total` and broken down by
  `wasm_authz_uninspectable_<reason>_total` (see the metrics table). The deny's
  gRPC message names the specific reason so the client can act on it.
