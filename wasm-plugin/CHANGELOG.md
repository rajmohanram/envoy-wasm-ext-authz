# Changelog

## [0.11.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.10.0...wasm-plugin-v0.11.0) (2026-06-20)


### Features

* **wasm-plugin:** consistent authz_ config keys + infer authz_enabled + h2c comment fixes ([#93](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/93)) ([9fcfcda](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/9fcfcdae8917b37b07f9d09b3d87e09cb32aaeee))

## [0.10.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.9.1...wasm-plugin-v0.10.0) (2026-06-17)


### Features

* **wasm-plugin:** indefinite descriptor retry + mandatory periodic re-fetch ([#87](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/87)) ([9137b5c](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/9137b5cef939b3b3f661662acd44fbb46bd053bc))

## [0.9.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.9.0...wasm-plugin-v0.9.1) (2026-06-17)


### Bug Fixes

* **wasm-plugin:** close inspection gaps + de-duplicate log prefix ([#83](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/83)) ([2d351a1](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/2d351a11a75953b6c52721bbcd518dc069142a21))

## [0.9.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.8.0...wasm-plugin-v0.9.0) (2026-06-17)


### ⚠ BREAKING CHANGES

* **wasm-plugin:** response inspection is now OFF by default (authz_direction: request). Deployments that relied on response inspection must set authz_direction: "both" to restore it. The WAF-facing JSON shape also changes (proto3-canonical), so WAF rules tuned against the old WASM output should be re-validated — though this moves the shape toward the legacy transcoder's.

### Features

* **wasm-plugin:** canonical proto3 JSON to WAF + authz_direction toggle ([#79](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/79)) ([5bc0129](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/5bc012911d3c45a45b339a02ce138d243c0a70f2))

## [0.8.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.7.1...wasm-plugin-v0.8.0) (2026-06-17)


### Features

* **wasm-plugin:** forward-uninspectable + inspect-before-forward + direction-tagged AUTHZ logs ([#75](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/75)) ([90bb9dd](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/90bb9dd4a7b5df2a314d6b52f2c314177467c796))

## [0.7.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.7.0...wasm-plugin-v0.7.1) (2026-06-16)


### Performance

* **wasm-plugin:** cut hot-path allocs — field-order memo, WS header template, single time read ([#70](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/70)) ([7e0fc07](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/7e0fc073802839796353ee3eeaf93c030e574adf))

## [0.7.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.6.0...wasm-plugin-v0.7.0) (2026-06-15)


### Features

* **wasm-plugin:** WASM-introduced latency metrics (gRPC transcode, WS frame decode) ([#68](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/68)) ([e396491](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/e396491a85c5335fc6c2b64a2086e70b8280f780))

## [0.6.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.5.1...wasm-plugin-v0.6.0) (2026-06-13)


### ⚠ BREAKING CHANGES

* **wasm-plugin:** streaming & WebSocket inspection hardening ([#61](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/61))

### Features

* **authz-service:** validate proto descriptor at startup, add JSON inspection endpoint ([#58](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/58)) ([d4a62f8](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/d4a62f85f4c394e19141a92539de5ea1b789181f))
* **wasm-plugin:** streaming & WebSocket inspection hardening ([#61](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/61)) ([0919859](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/0919859db3a05abb01b1ee5aa2e54e13846ccf02))

## [0.5.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.5.0...wasm-plugin-v0.5.1) (2026-06-11)


### Bug Fixes

* **wasm-plugin:** make all gRPC terminal responses spec-compliant ([#56](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/56)) ([ff5088e](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/ff5088ea5c3378f2fa032a6b4cbca2149c6a5f35))

## [0.5.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.4.2...wasm-plugin-v0.5.0) (2026-06-10)


### ⚠ BREAKING CHANGES

* **wasm-plugin:** the per-protocol metric series are renamed. Old wasm_authz_(allowed|denied)_{grpc,rest,websocket}_total are replaced by the 7-class names above. External dashboards/alerts must migrate; the in-repo dashboard is already updated. Metrics-only change — no header/ body/verdict/on-wire behavior is altered.

### Features

* **wasm-plugin:** per-class traffic metrics, mode gauges, grand totals ([#52](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/52)) ([5ce435a](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/5ce435a0f5dcd6fdcb3d1e9cfbb9fb4a76e4bb09))

## [0.4.2](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.4.1...wasm-plugin-v0.4.2) (2026-06-10)


### Bug Fixes

* **wasm-plugin:** make descriptor-fetch failure logs actionable ([#50](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/50)) ([55ea19b](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/55ea19b09cb9fd1aeb976a353d1d8438991a720e))

## [0.4.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.4.0...wasm-plugin-v0.4.1) (2026-06-10)


### Refactoring

* **wasm-plugin:** production-safe log levels for high-RPS deployments ([#48](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/48)) ([4944b7f](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/4944b7fed3d9e7ad58094e19477358084d562c40))

## [0.4.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.3.1...wasm-plugin-v0.4.0) (2026-06-10)


### ⚠ BREAKING CHANGES

* **wasm-plugin:** x-waf-inspection no longer bypasses authorization in the filter (deployments must rely on Envoy routing for loop-prevention), and REST responses are no longer size-denied. New optional config key max_global_inflight_authz.

### Features

* **wasm-plugin:** scale-hardening — correctness, in-flight budget, performance ([#46](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/46)) ([047519b](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/047519b418cbb2681e8f318cd015174f35c51f89))

## [0.3.1](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.3.0...wasm-plugin-v0.3.1) (2026-06-10)


### Bug Fixes

* **wasm-plugin:** never run wasm-opt with -all (Envoy V8 segfault) ([#44](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/44)) ([dc3fb06](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/dc3fb069c0ccc3f9b0db9a7209ce7878d8ed2abd))

## [0.3.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.2.0...wasm-plugin-v0.3.0) (2026-06-10)


### ⚠ BREAKING CHANGES

* **security:** plaintext deployments (no TLS_CERT_FILE/TLS_KEY_FILE) now default to port 8080 instead of 8443. Set PORT=8443 explicitly to keep the old binding.

### CI

* **security:** native security scanning — gosec, govulncheck, OSV, Trivy, cargo-deny, CodeQL ([#41](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/41)) ([36422f6](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/36422f6517c0a5270b15e52aadd274360e31042e))

## [0.2.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.1.0...wasm-plugin-v0.2.0) (2026-06-09)


### Features

* add CI/CD workflows and restructure authz-service ([#1](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/1)) ([ef042c4](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/ef042c4e104e067f83c4b5166f807ae689d61e3c))
* **wasm-plugin:** add Rust WASM plugin source code ([3a13076](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/3a13076ac46ee9f579841519790ca114f930bf9d))


### Bug Fixes

* **wasm-plugin:** phase 1 safety, configurable deny, build hardening ([#27](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/27)) ([5880373](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/5880373a37b9cf8f2e6753385a0136d91eca7024))


### Performance

* **wasm-plugin:** high-scale levers — tunable authz cap (H8) + lazy buffers (H4) ([#31](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/31)) ([921786d](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/921786d5ea97aac3fd92a163483c75c1c906ef1a))
* **wasm-plugin:** Phase 2 performance — hot-path allocation cuts ([#29](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/29)) ([7b9aaf4](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/7b9aaf442c61a03b6d247f746ebae63ab0d3dab5))


### Refactoring

* **wasm-plugin:** Phase 3 — de-duplicate authz path + lock WAF subrequest faithfulness ([#30](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/30)) ([0f8b053](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/0f8b053c64dbfd760f555c82d00d4749973a89dc))

## [0.2.0](https://github.com/rajmohanram/envoy-wasm-ext-authz/compare/wasm-plugin-v0.1.0...wasm-plugin-v0.2.0) (2026-06-09)


### Features

* add CI/CD workflows and restructure authz-service ([#1](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/1)) ([ef042c4](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/ef042c4e104e067f83c4b5166f807ae689d61e3c))
* **wasm-plugin:** add Rust WASM plugin source code ([3a13076](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/3a13076ac46ee9f579841519790ca114f930bf9d))


### Bug Fixes

* **wasm-plugin:** phase 1 safety, configurable deny, build hardening ([#27](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/27)) ([5880373](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/5880373a37b9cf8f2e6753385a0136d91eca7024))


### Performance

* **wasm-plugin:** high-scale levers — tunable authz cap (H8) + lazy buffers (H4) ([#31](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/31)) ([921786d](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/921786d5ea97aac3fd92a163483c75c1c906ef1a))
* **wasm-plugin:** Phase 2 performance — hot-path allocation cuts ([#29](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/29)) ([7b9aaf4](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/7b9aaf442c61a03b6d247f746ebae63ab0d3dab5))


### Refactoring

* **wasm-plugin:** Phase 3 — de-duplicate authz path + lock WAF subrequest faithfulness ([#30](https://github.com/rajmohanram/envoy-wasm-ext-authz/issues/30)) ([0f8b053](https://github.com/rajmohanram/envoy-wasm-ext-authz/commit/0f8b053c64dbfd760f555c82d00d4749973a89dc))
