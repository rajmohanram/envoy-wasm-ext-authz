# Architecture

## Components

| Component          | Language / target      | Role                                                                                                                                                        |
| ------------------ | ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **wasm-plugin**    | Rust → `wasm32-wasip1` | Envoy HTTP filter. The **enforcement** layer: intercepts gRPC frames, decodes them, calls the authz-service, allows/blocks.                                 |
| **authz-service**  | Go (HTTP)              | The **control + decision** layer: serves Protobuf descriptors to the plugin, renders allow/deny verdicts (pass-through or via WAF), exposes health/metrics. |
| **WAF** (external) | any                    | Optional policy/inspection backend the authz-service delegates to in fail-closed mode.                                                                      |

## Component diagram

```text
                          ┌─────────────────────────────────────────────--─┐
   gRPC client ──HTTP/2──▶│                  Envoy Proxy                   │
                          │  ┌───────────────────────────────────────-───┐ │
                          │  │   WASM filter  (grpc_authz_filter.wasm)   │ │
                          │  │   • parse gRPC frames                     │ │
                          │  │   • prost-reflect decode (DescriptorPool) │ │
                          │  │   • auto-detect msg types from path       │ │
                          │  │   • POST /authorize per message           │ │
                          │  └─────────────────────────────────────────-─┘ │
                          └───────┬───────────────────────────┬─────────-──┘
              (1) GET descriptor  │                           │  forward to
                  at startup      │                           │  gRPC backend
                                  ▼                           ▼
                  ┌───────────────────────────┐        ┌──────────────┐
                  │       authz-service       │        │ gRPC backend │
                  │  :443  main server        │        └──────────────┘
                  │    ANY  /*   → /authorize │
                  │    GET  /descriptors[/:id]│
                  │    GET  /health /metrics  │
                  │  :8443 WAF proxy server   │
                  └─────────────┬─────────────┘
                                │ (fail_open=false &&
                                │  WAF enabled)
                                ▼
                        ┌──────────────┐
                        │  WAF service │
                        └──────────────┘
```

Note: the plugin reaches the authz-service through an **Envoy cluster**
(`ext_authz_cluster`, default `authz_cluster`) using an explicit `:authority`
header (`authz_service_authority`, default `authz-service`). Routing/TLS is the
cluster's responsibility — the plugin never hardcodes a URL.

## Two operating modes

The mode is chosen by configuration and is validated at startup on both sides.

### Fail-open (pass-through) — default

- Plugin: `fail_open=true` **requires** `authz_enabled=false`. The filter does
  **not** load a descriptor and does **not** authorize — gRPC passes straight
  through. (Misconfiguring `authz_enabled=true` here makes `on_configure` return
  `false`, stopping the filter.)
- Service: `FAIL_OPEN=true` → every `/authorize` call returns `allowed:true`
  immediately.

### Fail-closed (strict) — opt-in

- Plugin: `fail_open=false` **requires** `authz_enabled=true` **and** a
  `descriptor_path`. The filter fetches the descriptor and authorizes every
  message; if the descriptor can't be loaded, requests are denied.
- Service: `FAIL_OPEN=false` → delegates each decision to the WAF
  (`WAF_ENABLED=true`). If the WAF is disabled, requests are denied by default;
  if the WAF is unreachable, the service falls back to its own fail-open flag.

## Startup: descriptor distribution

```text
authz-service                                   WASM filter (root context)
─────────────                                   ──────────────────────────
load DESCRIPTOR_FILE from disk into                on_configure: read plugin JSON
in-memory Store, keyed by filename                 (fail-closed → schedule a tick)
        │                                                  │
        │                                          on_tick (after initial delay):
        │   GET /descriptors/<name>?format=base64  dispatch_http_call via cluster
        │◀──────────────────────────────────────────────  │
        │   200 { name, data:<base64>, size_bytes }        │
        ├──────────────────────────────────────────────▶   on_http_call_response:
                                                            base64-decode → DescriptorPool::decode
                                                            store as Arc<DescriptorPool>
```

- Fetch is retried with exponential backoff (initial delay 3s, up to 8 retries,
  backoff `2^n` seconds) — see `wasm-plugin/src/config.rs` and `constants.rs`.
- The pool is stored as `Arc<DescriptorPool>` in the root context and **cloned by
  reference** into every per-request HTTP context (cheap; no pool copy per
  request).

## Request authorization (per message)

```text
gRPC request ─▶ Envoy ─▶ WASM filter
   on_http_request_headers : detect gRPC, cache method/path, auto-detect types
   on_http_request_body    : accumulate frames → for each complete frame:
        decode Protobuf (DynamicMessage) ──▶ message → JSON
        POST  /authorize   (body = message JSON, request headers forwarded)
        Action::Pause  ◀── filter pauses the request
                              authz-service: fail-open? → allow
                                             else → reverse-proxy to WAF,
                                                    decision from WAF status code
        { "allowed": bool, "reason": str } ──▶ handle_authz_response:
              allow → resume (Action::Continue)
              deny  → terminate with an error response
```

gRPC framing the filter understands: `[1-byte compression flag][4-byte
big-endian length][payload]` (`GRPC_FRAME_HEADER_SIZE = 5`). Frames are buffered
incrementally so streaming RPCs are authorized message-by-message rather than
buffering the whole stream.

## Response authorization (per message)

For server-streaming / unary responses the filter intercepts
`on_http_response_body`, parses each response frame, and authorizes it the same
way before letting it flow to the client — so individual response messages can be
blocked mid-stream.

## Other traffic paths

The plugin has dedicated handling so it doesn't break non-target traffic:

- **non-gRPC** requests (`src/authz/non_grpc.rs`) — handled/pass-through without
  Protobuf decoding.
- **WebSocket** upgrades (`src/authz/websocket.rs`, `src/websocket/`) — the
  filter tracks the protocol switch and frame/message counts transparently.

## Performance & safety characteristics

- **Concurrency:** authz calls are non-blocking and can run in parallel over
  HTTP/2 multiplexing (`MAX_PARALLEL_AUTHZ = 50`).
- **Buffer reuse:** per-context `json_buffer` and `authz_request_buffer` are
  pre-sized to cut allocations on the hot path.
- **Timeouts:** authz HTTP calls time out at 5s (`AUTHZ_TIMEOUT_SECS`).
- **DOS limits:** body ≤ 16 MB, authz request ≤ 256 KB, authz response ≤ 64 KB,
  recursion depth ≤ 32, ≤ 1000 repeated items, path ≤ 512 / name ≤ 256 bytes.
- **Service side:** atomic-counter metrics (no lock contention), graceful
  shutdown, panic-recovery middleware only (other concerns left to Envoy).
