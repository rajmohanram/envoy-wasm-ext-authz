# Changelog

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
