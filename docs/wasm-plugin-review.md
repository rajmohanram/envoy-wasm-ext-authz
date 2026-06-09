# wasm-plugin — Code Review & Refactor Plan

> Status (2026-06): **Phase 1 (safety/correctness), the configurable
> deny-on-uninspectable knob, and Phase 5 (build/supply-chain) are DONE** —
> merged in #27. **Phases 2–4 (performance, de-duplication, organization &
> libraries) remain** and are tracked by this document. Item IDs (A1, B1, C2, …)
> below are referenced by the implementation commits/PRs.

Reviewed: all 20 source files (~5,545 LOC) across `src/context.rs`,
`src/authz/`, `src/handlers/`, `src/utils.rs`, `src/config.rs`,
`src/websocket/`, `src/types.rs`, `src/constants.rs`, plus `Cargo.toml`,
`Makefile`, and the Rust CI jobs. Produced from four parallel deep-reads, then
the top safety finding was verified directly against the source.

## Severity legend

- **🔴 High** — security/safety bug, or a change with large correctness/perf impact.
- **🟠 Med** — meaningful improvement; worth doing.
- **🟡 Low** — polish / hygiene.

## Headline takeaways

The plugin is **well-disciplined in the small** (0 `unwrap`/`panic`/`expect`,
centralized constants, consistent fail-open/closed intent) but has **systemic
issues in the large**:

1. **A real panic/DoS on untrusted input** — gRPC and WebSocket frame-length
   parsing can integer-overflow on `wasm32` and panic, and it is invisible to
   the (host-run) tests.
2. **Two authorization-bypass gaps** — fragmented WebSocket messages and
   compressed gRPC frames skip authz; several dispatch paths don't enforce the
   size limits.
3. **A per-message allocation storm** on the streaming hot path (header clones,
   double `to_lowercase`, triple/quadruple JSON copy).
4. **Heavy duplication** — the same header-builder (×5), dispatch+fallback
   block (×4), frame-parse loop (×2), and decode/authorize handler (×3) are
   copy-pasted, and they have **diverged** (different status codes, different
   fail-open defaults) — a latent-bug surface.
5. **Thin tests** (~5, all UTF-8) over the exact untrusted-input parsers that
   most need them, and **CI lints the host target, not `wasm32`**.

---

## A. Security & safety 🔴

### A1. 🔴 gRPC frame-length integer overflow → panic (DoS)

`context.rs:741-761` (response) and `context.rs:959-987` (streaming request).

```rust
let length = u32::from_be_bytes([...]) as usize;          // attacker-controlled, up to ~4 GB
if offset + GRPC_FRAME_HEADER_SIZE + length > self.response_buffer.len() { break; }
let message_bytes = self.response_buffer[offset+5 .. offset+5+length].to_vec();
```

On `wasm32`, `usize` is 32-bit, so `offset + 5 + length` **wraps** for a crafted
`length` near `u32::MAX`. The wrapped-small sum passes the `> len()` guard, then
the slice `[5 .. wrapped]` has `start > end` → **panic** → the filter aborts the
request. `MAX_BODY_SIZE` bounds the _buffer_, not the _declared frame length_
before the check. **Tests run on a 64-bit host where this can't reproduce.**
Fix: `checked_add`, or `length > buf.len().saturating_sub(offset + 5)`.

### A2. 🔴 WebSocket 64-bit length overflow → panic + size-check bypass

`websocket/header.rs:88` and `websocket/parser.rs:115-128`.

```rust
let total_frame_size = header_size + (if masked {4} else {0}) + payload_length; // u64→usize, unchecked
if total_frame_size > config.max_frame_size { ... }
```

A 127-indicator frame with a huge 64-bit length wraps the add, defeats the
`max_frame_size` check, and the later `buffer[payload_start..payload_end]` slice
panics. Validate `payload_length <= max_frame_size` _inside_ `parse_payload_length`
before any arithmetic; use `checked_add`.

### A3. 🔴 Authorization bypass — fragmented WebSocket messages

`authz/websocket.rs:236-242` (`filter_data_frames`) drops any frame with
`fin == false` and all `Continuation` frames, so they are **never sent to
authz**. A client can split a payload across fragments to bypass inspection
entirely (and it currently _allows_ regardless of `fail_open`). Fix: reassemble
fragments before authorizing, or fail-closed on fragmented frames.

### A4. 🔴 Authorization bypass — compressed gRPC frames silently mishandled

`context.rs:740` reads the frame compression flag into `_flags` and discards it.
A frame with the compression bit set is fed to the protobuf decoder as if
uncompressed → decode fails → (fail-open) allowed or (fail-closed) denied, but
never actually inspected. Either reject compressed frames explicitly or decode
them; today the behavior is accidental.

### A5. 🟠 Size limits (`MAX_AUTHZ_REQUEST_SIZE`) not enforced on all dispatch paths

Enforced only on the gRPC request path (`handlers/common.rs:461`, guarded by
`validate_size==true`). **Not** enforced for: response-direction authz
(`validate_size=false`, `handlers/common.rs:376`), non-gRPC
(`authz/non_grpc.rs:241,371`), or WebSocket (`authz/websocket.rs:307`). With the
unbounded-string amplification in A6, a large message ships wholesale to the
authz service. Enforce one size guard on every dispatch path.

### A6. 🟠 protobuf→JSON conversion has unbounded fields

`utils.rs:197-255`. Depth (`MAX_RECURSION_DEPTH`), array length
(`MAX_ARRAY_ITEMS`), and scalar `bytes` (`MAX_BYTES_FIELD_SIZE`) are capped, but:

- **`String` fields are unbounded** (`utils.rs:217,238`) — a multi-MB string is
  copied verbatim into the authz request body (amplification/DoS).
- `bytes` inside a repeated field and `Map` fields fall through to
  `"unsupported_type"`/`"map_field"` (`utils.rs:243,248`) — **silent data loss**,
  so authz never sees those fields (a correctness + policy gap).

Switching to `prost_reflect`'s built-in `DynamicMessage: Serialize` fixes the
Map/bytes-in-list correctness gaps _and_ removes hand-rolled limit code (see E3).

### A7. 🟠 Client headers forwarded to authz without stripping trust signals

`authz/common.rs:165-181`, `authz/non_grpc.rs:201-219`. The plugin injects
trusted metadata (`x-waf-inspection`, `x-authz-direction`, `x-original-*`,
`x-response-status`) and then appends **all** client headers (minus a tiny
denylist). A client sending its own `x-waf-inspection: true` (the loop-breaker)
or `x-authz-*`/`x-original-*` gets it forwarded alongside the trusted copy — the
WAF may read the attacker-controlled one. Strip all `x-authz-*`, `x-original-*`,
`x-waf-inspection`, `x-response-status`, `x-grpc-*` from client input before
forwarding, and confirm the ingress side overrides `x-waf-inspection`.

### A8. 🟡 Two duplicated `mem::transmute::<&str,&'static str>` unsafe blocks

`authz/common.rs:193-198`, `authz/non_grpc.rs:228-233`. Sound _today_ (the
proxy-wasm host copies header bytes synchronously and `authz_header_storage`
isn't mutated between transmute and dispatch), but fragile: any future `.push`
to the storage before dispatch would reallocate and invalidate the pointers.
Encapsulate in one audited helper, or avoid the transmute by passing owned
headers (newer proxy-wasm accepts non-`'static`).

### A9. 🟡 Inconsistent fail-open default on malformed authz reply

`authz/response.rs:97` defaults a missing `allowed` field to **deny**;
`authz/websocket.rs:561` defaults to `self.fail_open` (could **allow**). Same
concept, two behaviors — unify into one typed `#[derive(Deserialize)] AuthzDecision`.

---

## B. Performance (per-request / per-message hot path) 🟠

### B1. 🔴 Per-message allocation storm in the streaming authz dispatch

For **every** gRPC message in a stream, the dispatch path currently does:

- **Full header-vector clone** — `self.request_headers.clone()` /
  `response_headers.clone()` (`authz/common.rs:273-277`, `handlers/common.rs:481-485`).
- **`to_lowercase()` per header, twice** — once in the pseudo-header scan
  (`common.rs:80`) and once in the filter loop (`common.rs:166`). Header names are
  ASCII → use `eq_ignore_ascii_case` (zero-alloc).
- **Per-header `String` clone** into `authz_header_storage` (`common.rs:180`).
- **Triple/quadruple JSON copy** — message bytes `to_vec()` out of the buffer
  (`context.rs:753`), → `serde_json::Value` tree → `String` (`utils.rs:263-267`),
  → `json_buffer.as_bytes().to_vec()` (`handlers/common.rs:210,372`), →
  `extend_from_slice` into `authz_request_buffer`. The "buffer reuse" comment is
  negated by the intermediate `to_vec()`.

This is the single highest perf ROI. Target: build headers once (borrowed),
serialize the message **directly into `authz_request_buffer`** via
`serde_json::to_writer` / `DynamicMessage::serialize`.

### B2. 🟠 Whole-buffer clones to satisfy the borrow checker

`authz/websocket.rs:67,95` clone the entire (multi-MB) `request_body` /
`response_buffer` per body callback. `context.rs:538-539,676-677,726-727` also
`clear()`+`extend_from_slice` a buffer the host already returned as an owned
`Vec`. Restructure to split the borrow (take buffer out, parse, put back) or
parse into indices.

### B3. 🟠 O(n) `pending_authz` scans on every callback, some only for a debug log

`context.rs:119-122,147-150,800-809`, `handlers/common.rs:226-231,387-392`.
`.values().any(...)` / `.filter(...).count()` walk the whole map per callback
(O(n²) across 50 parallel calls); several `.count()` calls feed only a `debug!`
yet run unconditionally. Track a pending counter incrementally; gate debug counts
behind `log_enabled!`.

### B4. 🟠 `DynamicMessage::decode(descriptor.as_ref().clone(), ...)` per message

`handlers/common.rs:99,144,302`. `decode` takes the descriptor by value, so the
`Arc<MessageDescriptor>` cache still deep-clones the descriptor each message —
the cache only saves the name lookup. Minor vs B1 but worth noting.

### B5. 🟡 Redundant `.to_string()`/`.clone()` to dodge borrows

`authz/common.rs:254-256`, `handlers/common.rs:473-475`, `context.rs:512`.
Cached `Option<String>` values are cloned only to re-`as_deref()` them; the
streaming `path` local is allocated per call for a debug line. Removable by
restructuring `build_authz_headers` to borrow.

### B6. 🟡 `split('/').collect::<Vec>()` for fixed 2-way splits

`utils.rs:50,111,59,123`. Use `split_once('/')` / `rsplit_once('.')` — no Vec
allocation, clearer intent.

---

## C. Dead & repeated code 🟠

The biggest structural debt. These have **diverged**, which is the real danger.

| #      | Duplication                                          | Locations                                                                                                                                                                | Divergence / risk                                                                                                                                      |
| ------ | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| C1 🔴  | **Header builder** (×5)                              | `common.rs:60`, `non_grpc.rs:111` + `:351`, `websocket.rs:344`                                                                                                           | gRPC strips hop-by-hop; non_grpc strips a different set; websocket forwards no client headers                                                          |
| C2 🔴  | **dispatch + fail-open/closed** (×4)                 | `common.rs:308`, `non_grpc.rs:238` + `:368`, `websocket.rs:304`                                                                                                          | Returns **503 / 502 / 403/400** for the same "dispatch failed" — and a clean `handle_dispatch_error` (`common.rs:342`) already exists but isn't reused |
| C3 🔴  | **`dispatch_authz_call` vs `_parallel`** (~95% same) | `common.rs:226` vs `handlers/common.rs:443`                                                                                                                              | Differ only in return type + an unused `_is_response_authz` param                                                                                      |
| C4 🟠  | **gRPC frame-parse loop** (×2)                       | `context.rs:739` vs `:957`                                                                                                                                               | Should be `parse_grpc_frames(&buf) -> Vec<(Vec<u8>, usize)>`                                                                                           |
| C5 🟠  | **decode/authorize handlers** (×3)                   | `handlers/common.rs:96,136,286` + `:191` vs `:346`                                                                                                                       | Near-identical decode + authorize bodies                                                                                                               |
| C6 🟠  | **Identical `match` arms**                           | `context.rs:597-607,777-790,1003-1011`                                                                                                                                   | All 4 `GrpcMethodType` arms call the same fn → `Some(_) =>`                                                                                            |
| C7 🟠  | **callback router arms** (×4)                        | `context.rs:109-219`                                                                                                                                                     | Structurally identical; table-driven cuts ~110 → ~30 lines                                                                                             |
| C8 🟠  | **path parsers**                                     | `utils.rs:43` vs `:104`                                                                                                                                                  | `extract_service_method` reimplements `parse_grpc_path`                                                                                                |
| C9 🟡  | **Dead code**                                        | `websocket_message_count` (written never read, `websocket.rs:284`/`config.rs:370`); `_is_response_authz`, `_buffer_offset`, `track_pending_frame_authz`'s `_frame` param | Remove                                                                                                                                                 |
| C10 🟡 | **Stale docs**                                       | `authz/mod.rs:11-13` (omits non_grpc/websocket, refs a removed fn); duplicated rustdoc param blocks in `response.rs`/`websocket.rs`/`parser.rs`                          | Trim                                                                                                                                                   |

---

## D. Code organization 🟠

- **D1 🟠 God-functions.** `context.rs` has three 170–210-line functions:
  `on_http_request_headers` (`:245-452`, 4-level nesting),
  `on_http_request_body` (`:454-630`), `on_http_response_body` (`:665-851`), plus
  `handle_authz_response_parallel` (`:1083-1255`). Extract
  `reset_request_state()`, `classify_traffic()`, `validate_grpc_descriptor()`,
  and a shared frame-parser.
- **D2 🟠 Module seams for `context.rs` (1,256 LOC).** Split into `callback.rs`
  (the `on_http_call_response` router), `frame.rs` (shared parse loop), and move
  `handle_authz_response_parallel` next to its sibling in `authz/response.rs`.
- **D3 🟡 God-struct.** `GrpcAuthzFilter` (`types.rs:147-223`) has 30+ fields
  mixing gRPC / WebSocket / non-gRPC / caches / buffers — group into sub-structs.
- **D4 🟡 WebSocket file sprawl.** ~450 LOC across 6 files
  (`mod/config/frame/header/parser/validation`) with one consumer; consolidate to
  1–2 files.
- **D5 🟡 Naming.** `GrpcAuthzFilter` and the `[grpc_authz_filter]` log prefix are
  used for non-gRPC and WebSocket flows too — consider `AuthzFilter`.
- **D6 🟡 Stringly-typed flags.** `direction: &str` (`"request"`/`"response"`) and
  sentinel returns (`"unknown"`, magic JSON strings) → use enums / `Option`.

---

## E. Third-party libraries 🟠

Current deps are all current and appropriate (proxy-wasm 0.2.4, log 0.4, prost-reflect 0.14.7, serde 1, serde_json 1, base64 0.22.1). Opportunities:

- **E1 🟠 Trim default features for binary size.** `serde_json` and `base64` pull
  `std` by default. Set `base64 = { default-features = false, features = ["alloc"] }`;
  scope `serde_json` features. (`Cargo.toml:14-15`)
- **E2 🟠 Parse the authz reply into a typed struct, not `Value`.** The reply is
  just `{"allowed":bool,"reason":str}` (`context.rs:1139`, `authz/websocket.rs:557`).
  `#[derive(Deserialize)] struct AuthzDecision` via `from_slice` avoids the
  `serde_json::Value` allocation and fixes A9 in one place.
- **E3 🟠 Use `prost_reflect`'s `Serialize` impl** instead of the hand-rolled
  `dynamic_message_to_json_internal` (`utils.rs:197-255`) — closes the Map /
  bytes-in-list correctness gaps (A6) and serializes straight into the buffer.
- **E4 🟡 Error `Display`.** `ParseError` (`websocket/config.rs:5-24`) implements
  only `Debug`. Add a hand-written `Display` (lighter than pulling `thiserror`
  into a size-optimized cdylib).
- **E5 ✅ Keep.** `base64` (correctly used, not hand-rolled) and `u32::from_be_bytes`
  (no need for `byteorder`/`bytes`).

---

## F. Build & tooling 🟠

- **F1 🟠 `panic = "abort"`** is missing from `[profile.release]` (`Cargo.toml:17-21`).
  Removes unwinding tables → smaller WASM; unwinding across the host boundary is
  undesirable anyway. (Do this _after_ the panic-safety fixes in A1/A2.)
- **F2 🟠 CI lints the wrong target.** `wasm-clippy`/`wasm-test` run on the **host**
  (`ci.yml:282,305`) while only `wasm-build` uses `wasm32-wasip1` — and the
  Makefile clippy _does_ target wasm (`Makefile:34`). CI and Makefile disagree, so
  wasm-only issues slip through. Add `--target wasm32-wasip1` to the clippy job.
- **F3 🟠 No supply-chain scan.** Add `cargo audit` / `cargo deny check` to CI.
- **F4 🟡 `wasm-opt -Oz`** post-processing (binaryen) typically shaves another
  15–30% off `opt-level="z"`; add to Makefile + CI.
- **F5 🟡 Reproducibility.** No `rust-toolchain.toml` (CI floats `stable`), no
  `clippy.toml`/`rustfmt.toml`. Pin them.
- **F6 🟡 `overflow-checks = true`** in release would turn the A1/A2 wraps into a
  clean abort rather than a silent bypass (trade-off with the panic on hot path —
  prefer fixing A1/A2 properly, this is a backstop).

---

## G. Testing 🔴 (coverage)

Only ~5 tests exist (all UTF-8 validation, `websocket/validation.rs`). The
untrusted-input parsers — the things most likely to panic in production — have
**zero** coverage. Highest value:

1. **WebSocket frame parser** (`header.rs`/`parser.rs`): 7/16/64-bit length
   boundaries (125/126/127), incomplete header/payload, masking violations both
   directions, control-frame rules, multi-frame buffers, and **adversarial 64-bit
   lengths** (locks in A2). Property/fuzz test for "never panics" (`proptest` / `cargo-fuzz`).
2. **gRPC frame-length parsing** (`context.rs:739,957`): incomplete frames,
   multi-frame batching, `MAX_PARALLEL_AUTHZ` boundary, **overflow with a huge
   declared length** (locks in A1) — must run on `wasm32` or with a `usize`-shimmed unit.
3. **Path parsing** (`utils.rs`): with/without package, length limits, malformed.
4. **protobuf→JSON limits** (`utils.rs`): depth/array/bytes truncation; the A6 gaps.
5. **Config validation** (`config.rs`): the fail_open/authz_enabled matrix,
   masking-direction defaults.

---

## H. Performance at scale (high-RPS / high-throughput streaming) 🟠

Section B lists the per-call allocations. This section is about **scaling
behavior** — what gets worse as message rate and concurrent-stream count grow.

> **Compliance constraint (GRC mandate):** **every** request and response
> message must be **synchronously** inspected and authorized — each message is
> held until its own verdict and only forwarded if allowed (a denial terminates
> the stream). This rules out reducing the *number* of authorizations (no
> `request_only`, no caching, no sampling) **and** any async/audit-mode
> shortcut. Two consequences:
>
> 1. It **validates the current architecture** — the pause-until-verdict model
>    (`Action::Pause` → resume on the authz callback) is exactly right and must
>    be preserved. The refactor must keep the invariant that *no message is
>    forwarded before its verdict* (verify denied messages actually terminate the
>    stream and aren't released by the buffer-drain — see H3).
> 2. Every message's forwarding latency = plugin overhead + the authz/WAF
>    round-trip. There is no hiding it, so **per-message overhead (Phase 2) and
>    authz-service/WAF latency are the only levers**, and concurrent in-flight
>    messages must stay **parallel** (current behavior — latency ≈ max, not sum).

**The scaling model to internalize:** the WASM VM is single-threaded *per Envoy
worker* (no locks, scales by adding workers), but this filter issues **one authz
round-trip per gRPC message**, not per request. So steady-state cost scales with
**(messages/sec × concurrent streams)**. A single 1,000-msg/s server-stream
generates 1,000 authorizations/s — the message rate, not the request rate, is
what loads the authz service and bounds per-worker throughput. Because the count
of authorizations is fixed by the mandate, scaling is about making each one
cheaper and reducing transport overhead.

### H1. 🟠 Batch the per-message authz dispatches — throughput win, with a latency caveat
Every streaming message does: decode → JSON → `dispatch_http_call` → pause →
resume (`context.rs:773-814`). The filter already collects up to
`MAX_PARALLEL_AUTHZ` messages buffered in one body callback into
`messages_to_authorize` (`context.rs:735`), then dispatches them as N **parallel**
calls and pauses once for all of them. Batching those already-collected messages
into **one** authz request (array of messages → array of verdicts) keeps full
per-message inspection (mandate satisfied) and cuts the WASM↔host call count and
HTTP/connection overhead N-fold.

**Caveat under synchronous enforcement:** the current parallel dispatch gives
per-message latency ≈ *max* of the batch (each authz runs concurrently). A single
batched request only preserves that if the **authz-service processes the batch's
messages concurrently** (fan-out to the WAF in parallel). If it inspects them
serially, batch latency becomes the *sum*, regressing every message's tail
latency — which is unacceptable when each message is held in-line. So batching is
a **throughput/CPU** optimization to weigh against latency, not a free win:
- Only pursue it with an authz-service batch endpoint that inspects concurrently.
- It does not batch across body callbacks (no artificial delay) — only messages
  that already arrived together.
- Keep `MAX_PARALLEL_AUTHZ` as the batch cap and make it configurable (H8).

Because we cannot reduce the *number* of authorizations and each is in-line, the
per-message efficiency items (H2–H6) and horizontal scaling of the
authz-service/WAF to message-rate throughput are the **load-bearing** levers; H1
is a secondary overhead optimization to evaluate against its latency trade-off.

### H2. 🟠 Amortize per-stream work that's currently redone per message
Request/authority headers don't change across a stream, but
`build_authz_headers` rebuilds and re-clones the whole header set **per message**
(see B1). Build the authz header set **once per stream**, cache the serialized
form, and reuse it for every message. The resolved descriptors/method-type are
already cached (`cached_*`); the header set is the un-amortized piece.

### H3. 🟠 Inconsistent streaming buffer strategy — response path risks O(n²)
The **request** path reads only new bytes (`get_http_request_body`,
`[offset..body_size]`, tracks `request_body_offset`, `context.rs:547-561`,
drains at `:1020`) — correct and O(n). The **response** path instead reads from
`0` and does `clear()` + `extend_from_slice` every chunk
(`context.rs:719-727`), then drains at `:824`. If Envoy's response body buffer
is cumulative (verify against the proxy-wasm body semantics for your pass-through
mode), reading from `0` each chunk re-copies the whole accumulated body → **O(n²)
bytes copied over a long stream**, and the `clear()` also discards any frame that
spans two chunks (a correctness bug). Unify both paths on the incremental
offset+drain model.

### H4. 🟠 Memory footprint under high concurrency
Each in-flight request owns a `GrpcAuthzFilter` with pre-allocated buffers
(`JSON_BUFFER_INITIAL_CAPACITY` 1 KB + `AUTHZ_REQUEST_BUFFER_INITIAL_CAPACITY`
2 KB + the body buffers, `types.rs`/`constants.rs`). At, say, 10k concurrent
streams that's ~30 MB of *idle* pre-allocation before any payload. Lazily
allocate these buffers on first use (or shrink initial capacities), and shrink
the 30+-field god-struct (D3) — per-context size is multiplied by concurrency.

### H5. 🟠 Allocation churn compounds at scale
The B1 storm (header clone + double `to_lowercase` + triple JSON copy) runs
**per message × message rate × concurrent streams**. Under WASM's `dlmalloc`,
that allocation churn is the steady-state CPU sink. The B1/B2 fixes (borrow
headers, `eq_ignore_ascii_case`, serialize straight into the reused buffer) have
multiplied impact here — this is where the perf phase pays off at scale.

### H6. 🟠 O(n²) pending-map scans at the batch limit
`MAX_PARALLEL_AUTHZ = 50` messages are dispatched, then each callback walks the
whole `pending_authz` map (`.values().any/filter/count`, `context.rs:800-809`,
B3) — O(n²) per batch, some of it only for a `debug!`. Track a pending counter
incrementally.

### H7. 🟡 VM-level levers (per-worker instantiation & footprint)
`panic = "abort"` + `wasm-opt -Oz` (F1/F4) shrink the binary, which lowers
per-worker VM **instantiation time** and memory — this matters when Envoy spins
up many workers or hot-reloads config under load, not just at build time. If
profiling later shows the allocator hot under churn, a bump/arena allocator for
per-request scratch is an option, but fix H5 first.

### H8. 🟡 Make `MAX_PARALLEL_AUTHZ` and the authz cluster tunable
The real throughput ceiling is the authz-service + the Envoy cluster's HTTP/2
connection pool / multiplexing to it (operator config), with `MAX_PARALLEL_AUTHZ`
(50) capping in-flight per stream. Make it configurable and document the
interaction so it can be tuned to the deployed authz-service capacity.

**Scale priority order (synchronous full per-message authz is mandatory):** H3
(fix the O(n²) response buffering) and H2/H5 (amortize + de-churn the per-message
hot path) are the load-bearing wins, since every message is authorized in-line
and must be cheap. The other dominant factor is the **authz-service/WAF
round-trip latency** (it's on every message's critical path) — scale it
horizontally to peak messages/sec and keep it fast; the authz-service hardening
already done (concurrency limiter, circuit breaker, connection pooling, metrics)
supports this. H1 (batch dispatches) is a secondary throughput/CPU optimization
to weigh against its latency caveat. Then H4 (concurrency memory) > H6/H7/H8.
Keep per-message authz **parallel** (current behavior) so concurrent messages
don't serialize.

---

## Proposed refactor phases (for your approval)

Sequenced low-risk → higher-touch, each independently shippable & testable. This
mirrors the authz-service phasing.

- **Phase 1 — Safety & correctness (🔴 must-fix). ✅ DONE (#27).** A1, A2 (checked
  arithmetic + parser-level length validation), A3 (reassemble fragmented
  WebSocket), A4 (deny un-inspectable, now configurable via
  `deny_on_uninspectable`, default deny), A5 (size-limit every dispatch path),
  frame/parser unit tests, and CI linting `wasm32` (F2). Deferred to later
  phases: A6 (protobuf→JSON limits → Phase 4/E3), A7 (strip client trust
  headers), A8 (encapsulate `unsafe`).
- **Phase 2 — Hot-path & at-scale performance (🟠).** B1 (kill the header
  clones, `to_lowercase`, and triple JSON copy; serialize into the buffer),
  B2/B3, plus the scale items: **H3** (unify the streaming buffer model; fix the
  response-path O(n²)/spanning-frame bug), **H2** (build authz headers once per
  stream), **H5/H6** (de-churn + incremental pending counter), **H4** (lazy
  per-context buffers). Benchmark before/after.
- **Phase 2b — Authz dispatch batching (🟠 scale, optional).** **H1** — send the
  already-collected batch in one authz request instead of N, **only if** the
  authz-service inspects the batch concurrently (else it regresses the in-line
  per-message latency the GRC mandate cares about). Make `MAX_PARALLEL_AUTHZ`
  configurable (H8). Cross-component change (needs an authz-service batch
  endpoint); evaluate the throughput-vs-latency trade-off before committing. _No
  `request_only`/caching/sampling/async — synchronous full per-message inspection
  is mandated; keep the pause-until-verdict model and parallel dispatch._
- **Phase 3 — De-duplication (🟠).** Unify C1–C8 into shared helpers (one header
  builder, one dispatch+fallback, one frame parser, one decode/authorize),
  routing all error paths through `handle_dispatch_error` so the 502/503/403
  divergence and the A9 fail-open divergence disappear. Remove C9 dead code.
- **Phase 4 — Organization & libraries (🟠/🟡).** Split `context.rs` (D1/D2),
  group struct fields (D3), consolidate websocket files (D4), adopt
  `prost_reflect::Serialize` + typed `AuthzDecision` (E2/E3), trim dep features
  (E1), add `Display` (E4).
- **Phase 5 — Build & supply chain (🟡). ✅ DONE (#27).** `wasm-opt -Oz -all`
  (F4, pinned binaryen), `cargo-audit` CI job (F3), pinned toolchain + rustfmt
  (F5). Note: `panic="abort"` (F1) was **not** adopted — it breaks proxy-wasm
  host-import linking. Also bumped proxy-wasm 0.2.4→0.2.5 (links on modern
  rust-lld) and `base64` to alloc-only.

A6 (protobuf→JSON limits) and A7/A8 (header stripping, unsafe encapsulation) fold
naturally into Phases 1/3.

---

## Risks & notes for the refactor

- The frame-overflow bugs **don't reproduce on a 64-bit host**, so we must add
  `wasm32` test execution (or a `usize`-parameterized unit) — otherwise the fix
  isn't actually verified.
- Several findings (A3 fragmentation bypass, A4 compressed frames) are **behavior
  changes** the way we close them (deny vs allow). We should confirm the intended
  policy with you before Phase 1.
- The plugin has almost no tests, so each phase should add the tests that protect
  the change — treat test coverage as part of the definition of done.
