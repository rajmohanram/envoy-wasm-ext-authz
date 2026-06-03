# WASM Plugin (Rust) — Implementation Details

The plugin is an Envoy HTTP filter written in Rust against the
[`proxy-wasm`](https://github.com/proxy-wasm/proxy-wasm-rust-sdk) SDK and
compiled to `wasm32-wasip1`. Its job is to intercept gRPC traffic, decode each
message reflectively against a runtime-loaded Protobuf descriptor pool, and
enforce allow/deny decisions returned by the authz-service.

## Crate & build profile

`wasm-plugin/Cargo.toml`:

```toml
[lib]
crate-type = ["cdylib"]          # produces a .wasm module

[dependencies]
proxy-wasm    = "0.2"            # Envoy WASM ABI
log           = "0.4"
prost-reflect = "0.14"           # dynamic Protobuf decode ⭐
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
| `src/authz/response.rs`                     | `authorize_response_message()` and stream-aware response handling.                                                                                                                 |
| `src/authz/non_grpc.rs`                     | Handling for non-gRPC requests (pass-through).                                                                                                                                     |
| `src/authz/websocket.rs` + `src/websocket/` | WebSocket upgrade detection and frame parsing.                                                                                                                                     |
| `src/handlers/`                             | HTTP header/utility helpers.                                                                                                                                                       |
| `src/utils.rs`                              | Frame parsing, gRPC method/type detection from the path, `DynamicMessage` ↔ JSON, base64, Google API HTTP-annotation extraction.                                                   |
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

## Message decoding & type detection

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

## Failure behavior

- **Descriptor load fails** in fail-open mode → warn and continue in
  pass-through; in fail-closed mode → all requests are denied until a successful
  load (logged as CRITICAL).
- **authz call fails / times out** → governed by the context's `fail_open` flag.
