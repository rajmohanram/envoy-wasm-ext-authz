# Objective & Purpose

## The problem

gRPC traffic is opaque to most edge infrastructure. Messages are length-prefixed,
binary-encoded Protocol Buffers carried over HTTP/2. To authorize or inspect a
gRPC call by its _content_ (not just its path/headers), a proxy normally has to
know the `.proto` schema of every service it fronts — which means either
hardcoding message definitions into the proxy or recompiling it per service.
Neither scales in a service mesh with many evolving gRPC services.

Worse, the inspection engines you'd want to apply — **enterprise WAFs (Radware,
F5, etc.)** — frequently understand **HTTP/1.1 only**. They can't parse HTTP/2
framing, gRPC length-prefixed frames, or protobuf bodies at all, so modern
gRPC (and WebSocket) traffic is simply invisible to them.

## The objective

Provide **content-aware, service-agnostic authorization for gRPC at the Envoy
edge** that:

- Works with **any** gRPC service without per-service code or recompilation.
- Understands message bodies, not just headers — decoding Protobuf to inspect
  fields, message-by-message, including streaming RPCs.
- Keeps the enforcement path fast and lightweight (a small WASM filter inside
  Envoy) while keeping policy/decision logic out-of-process (a separate service
  that can integrate with a WAF or other engines).
- Degrades safely: an explicit **fail-open** (pass-through) vs **fail-closed**
  (strict) posture, chosen by configuration.

## How the objective is met

The key idea is **descriptor-driven dynamic parsing**:

1. You compile your `.proto` files into a Protocol Buffer **descriptor set**
   (`protoc --descriptor_set_out=service.pb --include_imports ...`).
2. The Go authz-service loads that descriptor file at startup and serves it over
   HTTP.
3. The Rust WASM filter fetches the descriptor at runtime, builds an in-memory
   `DescriptorPool`, and uses `prost-reflect` to decode arbitrary gRPC messages
   reflectively — auto-detecting the request/response message types and the RPC
   kind (unary / server-streaming / client-streaming / bidirectional) directly
   from the gRPC path (`/package.Service/Method`).
4. For each decoded message the filter calls the authz-service, which renders an
   allow/deny verdict (pass-through, or delegated to a WAF).

Because the schema is data (a descriptor) rather than code, a **single WASM
binary serves all services** — you change services by changing configuration,
not by rebuilding the plugin.

## Design goals & principles

| Goal                       | How it shows up in the code                                                                                                                    |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| **Service-agnostic**       | No service-specific symbols in the plugin; types auto-detected from the gRPC path via the descriptor pool.                                     |
| **Separation of concerns** | Enforcement (fast, in-proxy WASM) is split from decision/policy (out-of-process Go service / WAF).                                             |
| **Safe by default**        | `fail_open=true` is the default; fail-closed requires explicit, validated config (`authz_enabled=true` + a descriptor path).                   |
| **Resilient loading**      | Descriptor fetch uses retries with exponential backoff; failure behavior depends on the fail-open/closed mode.                                 |
| **DOS-hardened**           | Hard limits on body size (16 MB), authz request (256 KB) / response (64 KB), recursion depth (32), array items (1000), path/name lengths.      |
| **Small footprint**        | WASM built with `opt-level="z"`, LTO, single codegen unit, stripped symbols (~0.5 MB). Go service depends on a few well-established libraries (`zerolog`, `automaxprocs`, `gobreaker`, `x/sync`, `prometheus/client_golang`). |
| **KISS at the edge**       | Cross-cutting concerns (rate limiting, request IDs, TLS, routing) are delegated to Envoy; the Go service keeps only panic-recovery middleware. |

## Primary use cases

- **Authorization** — allow/deny gRPC calls based on message content, delegated
  to a WAF or policy engine.
- **Observability / auditing** — decode and log gRPC requests, responses, and
  individual streaming messages in real time, for any service.
- **Security inspection** — route gRPC payloads through a WAF for inspection
  before they reach backends.

## What this project is _not_

- It does not implement authorization _policy_ itself — the Go service is a
  decision **broker** (fail-open or delegate-to-WAF), not a rule engine. Policy
  lives in the WAF or whatever backend you point it at.
- It is not a general HTTP gateway; it is purpose-built around the gRPC framing
  and Protobuf descriptor model — though it also authorizes **REST/JSON and
  WebSocket** traffic per message (reconstructing each faithfully as HTTP/1.1),
  not just gRPC.
