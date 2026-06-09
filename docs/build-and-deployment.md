# Build & Deployment

## Prerequisites

| Tool                                   | For                   | Notes                               |
| -------------------------------------- | --------------------- | ----------------------------------- |
| Go 1.26                                | authz-service         | Small dep set (`zerolog`, `automaxprocs`, `gobreaker`, `x/sync`, `prometheus/client_golang`). |
| Rust (stable) + `wasm32-wasip1` target | wasm-plugin           | `rustup target add wasm32-wasip1`.  |
| Docker (+ Buildx)                      | container images      | Multi-arch builds (amd64/arm64).    |
| `protoc`                               | descriptor generation | Produces the `.pb` descriptor set.  |

## Building the WASM plugin

```bash
cd wasm-plugin
make build-rust      # cargo build --target wasm32-wasip1 --release
                     # → copies to bin/grpc_authz_filter.wasm
```

Other `wasm-plugin` targets (`make help` analogue):

| Target                              | Action                                                                     |
| ----------------------------------- | -------------------------------------------------------------------------- |
| `make format` / `make format-check` | `cargo fmt` / `cargo fmt -- --check`                                       |
| `make lint`                         | `cargo clippy --target wasm32-wasip1 --all-targets -- -D warnings`         |
| `make check`                        | format-check + lint                                                        |
| `make dev`                          | format + lint + build                                                      |
| `make deploy`                       | `dev`, then restart `envoy-frontend` via docker-compose to reload the WASM |
| `make clean`                        | remove `bin/` and `cargo clean`                                            |

The release profile (in `Cargo.toml`) optimizes for size: `opt-level="z"`, LTO,
`codegen-units=1`, `strip=true` → ~0.5 MB binary.

## Building the authz-service

```bash
cd authz-service
make build           # native binary + linux amd64 & arm64 cross-builds → bin/
make run             # go run ./cmd/server
make test            # go test -race -coverprofile
make check           # format-check + vet + lint + test
make dev             # format + vet + lint + test + build
```

Run modes for local dev:

```bash
make dev-allow-all   # LOG_LEVEL=debug ENABLE_METRICS=true  (fail-open)
make dev-strict      # LOG_LEVEL=info  ENABLE_METRICS=true
```

> Note: the service requires `DESCRIPTOR_FILE` to be set, or it exits at startup.

## Docker image (authz-service)

`authz-service/Dockerfile` is a multi-stage build:

- **Build stage:** `golang:1.26-alpine`; static build
  (`CGO_ENABLED=0`, `-ldflags '-w -s'`).
- **Runtime stage:** `alpine:latest` + `ca-certificates`; runs as a non-root
  user (`appuser`, uid/gid 1000); creates `/app/descriptors`.
- **Ports:** `EXPOSE 8443 9090` (8443 = authz, 9090 = Prometheus metrics, plain HTTP).
- **Defaults:** `LOG_LEVEL=info`, `ENABLE_METRICS=true`, `METRICS_PORT=9090`,
  `PORT=8443`.

```bash
cd authz-service
make docker-build    # docker build -t authz-service .
make docker-run      # -p 8443:8443 -p 9090:9090, LOG_LEVEL=debug, ENABLE_METRICS=true
```

## CI — `.github/workflows/ci.yml`

Triggers: pull requests to `main` and manual `workflow_dispatch` (push triggers
are commented out). Highlights:

- **Path filtering** (`dorny/paths-filter`) — Go jobs run only when
  `authz-service/**` (or workflows) change; Rust jobs only when `wasm-plugin/**`
  (or `Cargo.toml`) change.
- **`check-wasm`** gate — Rust jobs run only if `wasm-plugin/Cargo.toml` exists,
  so the pipeline tolerates the plugin being absent.
- **Go jobs:** format check, golangci-lint, `go vet`, `go test -race` (+ Codecov
  upload), matrix binary build (linux amd64/arm64), and a multi-arch Docker build
  (not pushed).
- **Rust jobs:** `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`,
  and a `wasm32-wasip1` release build (artifact uploaded).
- **`ci-success`** summary job fails if any required job failed; skipped WASM jobs
  are tolerated.

## Releases — `.github/workflows/release-please.yml`

Versioning and releases for **authz-service** are automated from Conventional
Commits via **release-please** — the version (major/minor/patch) is derived from
commit messages, and merging the generated "Release PR" cuts the tag
(`authz-service-vX.Y.Z`), creates the GitHub Release, and triggers the artifact
builds:

- Server binaries for linux amd64 & arm64, version-stamped
  (`-X main.Version=<semver>`), attached to the release as `.tar.gz`.
- A multi-arch Docker image pushed to GHCR at
  `ghcr.io/<owner>/<repo>/authz-service`, tagged `{{version}}`,
  `{{major}}.{{minor}}`, `{{major}}`, and `latest`.

See **[releasing.md](./releasing.md)** for the full flow and how to add the
wasm-plugin as a second release component.

## Dependency automation

`.github/dependabot.yml` schedules weekly updates for Go modules, Cargo
dependencies, GitHub Actions, and Docker base images (capped PRs per ecosystem).

## Deployment topology (typical)

1. Generate `service.pb` from your protos and mount it into the authz-service;
   set `DESCRIPTOR_FILE=/app/descriptors/service.pb`.
2. Deploy the authz-service (container) with TLS certs if needed; it serves
   `/authorize`, `/descriptors`, `/health`, `/metrics`.
3. Define an Envoy **cluster** (matching the plugin's `ext_authz_cluster`) that
   routes to the authz-service, with SNI/Host matching `authz_service_authority`.
4. Load `grpc_authz_filter.wasm` into Envoy's HTTP filter chain with the plugin
   JSON config (see [configuration.md](./configuration.md)).
5. On startup the filter fetches the descriptor from the authz-service and begins
   authorizing gRPC traffic per the configured mode.
