# envoy-wasm-ext-authz

**Service-agnostic, content-aware authorization for gRPC at the Envoy edge.**

An Envoy HTTP filter (compiled to WebAssembly, in Rust) intercepts gRPC traffic,
decodes each message using Protocol Buffer descriptors loaded **dynamically at
runtime** — so it works for _any_ gRPC service without recompilation — and asks a
companion Go service whether each request/response message should be allowed. The
Go service either fails open (pass-through) or delegates the decision to an
external Web Application Firewall (WAF), and serves the proto descriptors the
plugin needs.

The schema is **data** (a descriptor), not code, so a single WASM binary serves
all services — you change services by changing configuration, not by rebuilding.

## Components

| Component                           | Language / target      | Role                                                                                                                                                 |
| ----------------------------------- | ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`wasm-plugin/`](./wasm-plugin)     | Rust → `wasm32-wasip1` | Envoy HTTP filter. **Enforcement** layer: intercepts gRPC / REST / WebSocket, reconstructs each message as clean HTTP/1.1 (gRPC → JSON via `prost-reflect`), calls the authz-service, allows/blocks per message. |
| [`authz-service/`](./authz-service) | Go (HTTP)              | **Decision** layer: serves Protobuf descriptors, forwards each subrequest to a WAF and maps the verdict, exposes health/metrics.            |

## Architecture

A WAF that understands HTTP/1.1 but not HTTP/2 / gRPC / protobuf can't see modern
gRPC traffic. This filter bridges that gap — it presents every message to the WAF
as a faithful HTTP/1.1 subrequest and enforces the verdict in-line, per message.

```text
gRPC / REST / WS client ──TLS──▶ Envoy + WASM filter ──▶ backend
                                   │  reconstruct each message as HTTP/1.1
                                   ▼
                              authz-service ──▶ WAF (allow 2xx / deny 4xx-5xx)
                              └─ also serves the proto descriptor to the filter
```

The filter reaches the authz-service through an Envoy **cluster**
(`authz_cluster_name`), fetches the descriptor at startup, and authorizes
message-by-message — including mid-stream, both request and response. Diagrams and
the full flow are in **[docs/architecture.md](./docs/architecture.md)**.

### Operating modes

| Mode                     | Behavior                                                                                                                                                          |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Fail-open** (default)  | Pass-through. The filter loads no descriptor and does not authorize; the service allows everything.                                                               |
| **Fail-closed** (strict) | The filter fetches the descriptor and authorizes every message; the service delegates each decision to a real external WAF (allow on `2xx`, deny on `4xx`/`5xx`). |

## Repository layout

```text
envoy-wasm-ext-authz/
├── wasm-plugin/      Rust Envoy filter (enforcement)
├── authz-service/    Go decision + descriptor service
├── deploy/           Observability assets (Grafana, Prometheus) + harness pointer
├── docs/             Architecture & implementation docs
└── .github/          CI, release, and Dependabot workflows
```

## Quick start

```bash
# 1. Build the WASM plugin
(cd wasm-plugin && make build-rust)        # → wasm-plugin/bin/grpc_authz_filter.wasm

# 2. Build / test the authz-service
(cd authz-service && make build)

# 3. Run the full end-to-end stack (Envoy + filter + authz-service + backends + mock WAF)
#    via the integration harness — see deploy/README.md for the link.
```

The runnable stack lives in the **integration harness**
([`grpc-server-streaming` repo, `deploy/`](https://github.com/rajmohanram/grpc-server-streaming/tree/main/deploy)) —
a single `docker compose up` with backends + a mock WAF. This repo's
[`deploy/`](./deploy) holds the **observability** assets (Grafana dashboards,
Prometheus scrape/alerts).

## Documentation

| Doc                                                              | Contents                                                    |
| ---------------------------------------------------------------- | ----------------------------------------------------------- |
| [docs/objective-and-purpose.md](./docs/objective-and-purpose.md) | Why the project exists, the problem it solves, design goals |
| [docs/architecture.md](./docs/architecture.md)                   | Components, flows, sequence diagrams, the two modes         |
| [docs/wasm-plugin.md](./docs/wasm-plugin.md)                     | Rust filter internals                                       |
| [docs/authz-service.md](./docs/authz-service.md)                 | Go service internals                                        |
| [docs/configuration.md](./docs/configuration.md)                 | Every config option, both components                        |
| [docs/build-and-deployment.md](./docs/build-and-deployment.md)   | Building, Docker, CI/CD, releases                           |
| [docs/releasing.md](./docs/releasing.md)                         | Automated versioning & releases (release-please)            |
| [deploy/README.md](./deploy/README.md)                           | Running the sample stack + WAF requirements                 |

## Build & CI

- **WASM plugin:** `cargo build --target wasm32-wasip1 --release`; size-optimized
  (`opt-level="z"`, LTO, stripped → ~0.5 MB).
- **authz-service:** Go 1.26, small dep set (`zerolog`, `automaxprocs`, `gobreaker`, `x/sync`, `prometheus/client_golang`); multi-arch
  (`linux/amd64`, `linux/arm64`) Docker image.
- **GitHub Actions:** path-filtered CI (fmt/lint/vet/test/build for both), and
  tag-driven releases (`v*.*.*`) publishing the Docker image to GHCR plus the
  `.wasm` and binaries.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
