# Documentation — envoy-wasm-ext-authz

This folder documents the **gRPC Authorization WASM plugin for Envoy** and its
companion control-plane service. It is organized so you can read top-to-bottom
or jump to the topic you need.

| Document                                               | What it covers                                                      |
| ------------------------------------------------------ | ------------------------------------------------------------------- |
| [objective-and-purpose.md](./objective-and-purpose.md) | Why the project exists, the problem it solves, design goals         |
| [architecture.md](./architecture.md)                   | High-level component view, request/response flow, sequence diagrams |
| [wasm-plugin.md](./wasm-plugin.md)                     | Implementation details of the Rust Envoy WASM filter                |
| [authz-service.md](./authz-service.md)                 | Implementation details of the Go authorization / control service    |
| [configuration.md](./configuration.md)                 | Every config knob for both components, with defaults                |
| [build-and-deployment.md](./build-and-deployment.md)   | Building, Docker images, CI/CD, releases                            |
| [releasing.md](./releasing.md)                         | Automated versioning & releases (release-please)                    |

## Repository layout

```text
envoy-wasm-ext-authz/
├── wasm-plugin/      Rust → wasm32-wasip1 Envoy filter (enforcement layer)
├── authz-service/    Go HTTP service (decision + descriptor serving + WAF proxy)
├── .github/          CI, release, and Dependabot workflows
└── docs/             You are here
```

## One-paragraph summary

An Envoy HTTP filter (compiled to WebAssembly, in Rust) intercepts gRPC traffic,
decodes each gRPC frame using Protocol Buffer descriptors loaded **dynamically at
runtime** — so it works for _any_ gRPC service without recompilation — and asks a
companion Go service whether each request/response message should be allowed. The
Go service either fails open (pass-through) or delegates the decision to an
external Web Application Firewall (WAF), and also serves the proto descriptors the
plugin needs. The result is service-agnostic, descriptor-driven authorization and
observability for gRPC at the edge.
