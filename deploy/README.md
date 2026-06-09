# Sample Deployment

A reference Docker Compose stack that runs the gRPC Authorization WASM filter
inside Envoy together with the `authz-service` from this repo, in front of your
own gRPC backend.

```text
gRPC client ──TLS/h2──▶ Envoy :8443 ──▶ gRPC backend (external)
                          │  WASM filter authorizes each message
                          ▼
                     authz-service :443
                     (fail-closed → delegates to a real WAF via WAF_URL)
```

> **Scope note.** Both the **gRPC backend** and the **WAF** are real, external
> services and are intentionally not part of this stack — this compose runs only
> Envoy + authz-service. Point Envoy at your running backend via
> `grpc_backend_cluster` in `envoy/envoy.yaml`, and see
> [WAF requirements](#waf-requirements) for what the WAF side must be configured
> to do.

## Runnable end-to-end integration stack

This folder is a **production reference** (clean config; the backend and WAF are
your own real services). For a **fully runnable, end-to-end test stack** — Envoy +
the WASM filter + `authz-service` + real gRPC/REST/WebSocket backends + a mock WAF,
exercising the inline-WAF model with per-message allow/deny — see the integration
harness:

**→ [`grpc-server-streaming` repo, `deploy/`](https://github.com/rajmohanram/grpc-server-streaming/tree/main/deploy)**

It pulls the backends and `authz-service` from GHCR and comes up with a single
`docker compose up`. That harness is the single source of truth for the runnable
configuration; this sample stays minimal and provider-agnostic on purpose (no test
backends or mock WAF), so the two don't drift.

## Contents

| Path | Purpose |
| --- | --- |
| `docker-compose.yaml` | Envoy + authz-service (backend & WAF are external) |
| `envoy/envoy.yaml` | Envoy config: TLS listener, WASM filter, clusters |
| `.env.example` | Copy to `.env` and set `WAF_URL` etc. |
| `scripts/generate-certs.sh` | Self-signed certs for local/dev use |
| `descriptors/` | Drop your `service.pb` descriptor here |
| `observability/` | Grafana dashboard + Prometheus alert rules and scrape config |

## Prerequisites

- Docker + Docker Compose
- The WASM plugin and authz-service from this repo
- `protoc` (to generate the descriptor)
- A running **gRPC backend** reachable from Envoy (external)
- A reachable **WAF** endpoint for fail-closed mode (external, see below)

## Quick start

1. **Build the WASM plugin** and copy it where Envoy expects it:

   ```bash
   (cd ../wasm-plugin && make build-rust)
   cp ../wasm-plugin/bin/grpc_authz_filter.wasm envoy/grpc_authz_filter.wasm
   ```

2. **Generate the descriptor** from your `.proto` and place it in `descriptors/`:

   ```bash
   protoc --descriptor_set_out=descriptors/service.pb --include_imports your_service.proto
   ```

   (See [`descriptors/README.md`](./descriptors/README.md).)

3. **Generate dev TLS certs** (local/dev only):

   ```bash
   ./scripts/generate-certs.sh
   ```

4. **Configure the environment** — copy and edit `.env`:

   ```bash
   cp .env.example .env
   # set WAF_URL to your real WAF endpoint (required in fail-closed mode)
   ```

5. **Point Envoy at your external gRPC backend** — edit `grpc_backend_cluster`
   in `envoy/envoy.yaml` (the `socket_address` host/port). For a backend running
   on the Docker host, use `host.docker.internal`; otherwise use its DNS name.

6. **Start:**

   ```bash
   docker compose up -d
   docker compose logs -f envoy-frontend authz-service
   ```

   gRPC clients connect to `https://localhost:8443`. Envoy admin is on `:9901`.

## Operating modes

The mode is set in **two** places that must agree — the Envoy WASM config block
(`envoy/envoy.yaml`) and the authz-service env (`.env`):

| Mode | WASM config | authz-service env |
| --- | --- | --- |
| **Pass-through** | `fail_open: true`, `authz_enabled: false` | `FAIL_OPEN=true` |
| **Strict (real WAF)** | `fail_open: false`, `authz_enabled: true`, `descriptor_path` set | `FAIL_OPEN=false`, `WAF_ENABLED=true`, `WAF_URL=…` |

The sample ships in **strict** mode. See
[`../docs/configuration.md`](../docs/configuration.md) for every option.

## WAF requirements

In strict mode the authz-service forwards each authorization request to your WAF
(`WAF_URL`) and turns the WAF's **HTTP status code** into the verdict. Configuring
the WAF itself is out of scope for this project; your WAF must be set up to:

- **Accept the forwarded authorization request** over HTTPS at `WAF_URL`. The
  authz-service streams the original request (method, path, headers, and the
  gRPC message rendered as JSON) to the WAF as a reverse-proxied call.
- **Return a verdict via status code:** `2xx` → **allow**, any `4xx`/`5xx` →
  **deny**. The response body is not required for the decision.
- **Respond within `WAF_TIMEOUT`** (default 5s). On timeout/unreachable, the
  authz-service falls back to its own `FAIL_OPEN` setting.
- **Preserve the proxy chain:** the authz-service appends its address to
  `X-Forwarded-For`; the WAF should keep/extend it rather than overwrite it.
- **Present a valid TLS certificate.** Keep `WAF_TLS_SKIP_VERIFY=false` in
  production so the certificate is verified.
- **Expose a health endpoint** if you want to health-check it from your platform
  (the authz-service does not health-check the WAF itself).

## Monitoring

Set `ENABLE_METRICS=true` to expose Prometheus metrics at `GET /metrics`. The
[`observability/`](./observability/) folder has a ready-to-import Grafana
dashboard, Prometheus alert rules, and an example scrape job — see
[`observability/README.md`](./observability/README.md). With `LOG_FORMAT=json`
(the default) access logs are structured for log aggregators.

## Security notes

- **Nothing sensitive is committed.** `deploy/.gitignore` excludes `certs/`,
  all `*.pem`/`*.key`, generated `descriptors/*.pb`, and `.env`. Keep it that way.
- The bundled certs are **self-signed for local use**; the Envoy upstream TLS
  contexts use `ACCEPT_UNTRUSTED`. For production, use real CA-issued certs and
  a proper `validation_context` (trusted CA + SAN verification).
- Replace `localhost` in `envoy/envoy.yaml` `domains` with your real authority,
  and scope it to your environment.
