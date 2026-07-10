# Changelog

## [5.4.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v5.3.0...authz-service-v5.4.0) (2026-07-10)


### Features

* **authz-service:** diagnose+fix "WAF unavailable" denials + version-inject image ([#99](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/99)) ([fef22fc](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/fef22fc641e1a5ecafa302505ce7e9ae6c37bba4))

## [5.3.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v5.2.0...authz-service-v5.3.0) (2026-06-22)


### Features

* **authz-service:** access-log bytes + waf_response, drop peer, strip loopback XFF ([#97](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/97)) ([1add334](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/1add3341255900c4c5cfcdfe0ec2a8b20fa0e3dc))

## [5.2.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v5.1.0...authz-service-v5.2.0) (2026-06-18)


### Features

* **authz-service:** add authority, protocol, content_type to access logs ([#91](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/91)) ([d2df700](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/d2df7000db7e7410fc56cb4cca24dda686592060))

## [5.1.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v5.0.1...authz-service-v5.1.0) (2026-06-17)


### Features

* **authz-service:** hot-reload the proto descriptor without a restart ([#88](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/88)) ([c8bc376](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/c8bc376228ace45b851cb130e04e00c0217acaa0))

## [5.0.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v5.0.0...authz-service-v5.0.1) (2026-06-17)


### Bug Fixes

* **authz-service:** reload TOCTOU + remove dead code ([#84](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/84)) ([d285bec](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/d285bece51ffc5203c31a12e74c75d5a015ac407))

## [5.0.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v4.3.0...authz-service-v5.0.0) (2026-06-17)


### ⚠ BREAKING CHANGES

* **authz-service:** the waf.exempt_paths YAML key and WAF_EXEMPT_PATHS env var are no longer recognized. Because YAML is parsed strictly (unknown keys fail startup), any config still containing waf.exempt_paths must remove it before upgrading.

### Features

* **authz-service:** remove WAF inspection exemption; keep hot reload + direction in access logs ([#81](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/81)) ([3dc2fa6](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/3dc2fa6cbd9b260268c82a530bb3db59eefeaa68))

## [4.3.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v4.2.3...authz-service-v4.3.0) (2026-06-17)


### Features

* **authz-service:** WAF inspection exemption list + hot config reload ([#77](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/77)) ([78e96f0](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/78e96f0603df1013dc82492273d27ce48fd96bd5))

## [4.2.3](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v4.2.2...authz-service-v4.2.3) (2026-06-16)


### Performance

* **authz-service:** cut per-request allocs + metric lock contention ([#71](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/71)) ([be9bc26](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/be9bc26b4534ca4cfe28cb62efbc31e12005f94e))

## [4.2.2](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v4.2.1...authz-service-v4.2.2) (2026-06-15)


### Bug Fixes

* **authz-service:** bound WAF conn pool to concurrency + hard-disable H2 ([#66](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/66)) ([8ea9b0a](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/8ea9b0aeb57e3bab4ee25275986c767c47548a58))

## [4.2.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v4.2.0...authz-service-v4.2.1) (2026-06-13)


### Bug Fixes

* **authz-service:** guaranteed panic capture + fail-loud on invalid env config ([#62](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/62)) ([beff68b](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/beff68b339f3095e047d016503e37de95d9513b3))

## [4.2.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v4.1.0...authz-service-v4.2.0) (2026-06-11)


### Features

* **authz-service:** validate proto descriptor at startup, add JSON inspection endpoint ([#58](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/58)) ([d4a62f8](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/d4a62f85f4c394e19141a92539de5ea1b789181f))

## [4.1.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v4.0.0...authz-service-v4.1.0) (2026-06-11)


### Features

* **authz-service:** YAML config file, new metrics & dashboards ([#54](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/54)) ([e6f49c6](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/e6f49c6fdf9dd019525311073b5c38a324c19b70))

## [4.0.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v3.0.0...authz-service-v4.0.0) (2026-06-10)


### ⚠ BREAKING CHANGES

* **security:** plaintext deployments (no TLS_CERT_FILE/TLS_KEY_FILE) now default to port 8080 instead of 8443. Set PORT=8443 explicitly to keep the old binding.

### CI

* **security:** native security scanning — gosec, govulncheck, OSV, Trivy, cargo-deny, CodeQL ([#41](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/41)) ([36422f6](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/36422f6517c0a5270b15e52aadd274360e31042e))

## [3.0.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v2.0.0...authz-service-v3.0.0) (2026-06-09)


### ⚠ BREAKING CHANGES

* **authz-service:** authz-service no longer listens on :443 by default — the main port default is now :8443 (PORT). The /metrics endpoint moves off the main port to a dedicated plain-HTTP port (METRICS_PORT, default 9090) and is enabled by default (ENABLE_METRICS=true). The WAF-proxy server is removed: WAF_PROXY_ENABLED and WAF_PROXY_PORT no longer have any effect. Update Envoy ext_authz clusters, Kubernetes Services/probes, and Prometheus scrape configs accordingly.

### Features

* **authz-service:** dedicated metrics port, remove WAF-proxy server, default to :8443 ([#39](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/39)) ([c44b250](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/c44b2508119af020a813fbf2673945f9182c4e0f))

## [2.0.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v1.0.1...authz-service-v2.0.0) (2026-06-09)


### ⚠ BREAKING CHANGES

* **authz-service:** the WAF-proxy server on :8443 no longer starts by default (WAF_PROXY_ENABLED, default false). Deployments routing X-WAF-Inspection traffic to authz-service:8443 must set WAF_PROXY_ENABLED=true, or have Envoy answer that traffic with a direct_response. First shipped (mis-versioned) in 1.0.1.

### Bug Fixes

* **authz-service:** re-version the WAF_PROXY_ENABLED breaking default to 2.0.0 ([cb4d6f8](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/cb4d6f8c5b2767ac68a3f00a29398566b059ee7a))

## [1.0.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/authz-service-v1.0.0...authz-service-v1.0.1) (2026-06-09)


### Performance

* **wasm-plugin:** high-scale levers — tunable authz cap (H8) + lazy buffers (H4) ([#31](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/31)) ([921786d](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/921786d5ea97aac3fd92a163483c75c1c906ef1a))

## 1.0.0 (2026-06-03)


### Features

* add CI/CD workflows and restructure authz-service ([#1](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/1)) ([ef042c4](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/ef042c4e104e067f83c4b5166f807ae689d61e3c))
