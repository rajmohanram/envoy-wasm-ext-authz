#!/usr/bin/env bash
# Wasm load smoke-test: boot Envoy with the built filter and assert the V8 VM
# instantiates and serves. Catches the class of failure that shipped in v0.3.0,
# where a wasm-opt encoding segfaulted Envoy at module load (exit 139) — which
# no unit test or `wasm-opt` validation detects, only actually loading it in
# Envoy does.
#
# Usage: ci/smoke-test.sh <path-to-wasm> [envoy-image]
set -euo pipefail

WASM="${1:?usage: smoke-test.sh <path-to-wasm> [envoy-image]}"
# Pin to the deployment's Envoy (V8 build is what matters for this test).
ENVOY_IMAGE="${2:-envoyproxy/envoy:v1.38.1}"

HERE="$(cd "$(dirname "$0")" && pwd)"
WASM_ABS="$(cd "$(dirname "$WASM")" && pwd)/$(basename "$WASM")"
[ -f "$WASM_ABS" ] || { echo "✗ wasm not found: $WASM_ABS"; exit 1; }

name="wasm-smoke-$$"
echo "→ loading $(basename "$WASM_ABS") ($(wc -c <"$WASM_ABS") bytes) into $ENVOY_IMAGE"

docker run -d --name "$name" \
  -v "$WASM_ABS":/etc/envoy/grpc_authz_filter.wasm:ro \
  -v "$HERE/smoke-envoy.yaml":/etc/envoy/envoy.yaml:ro \
  -p 10000:10000 \
  "$ENVOY_IMAGE" \
  -c /etc/envoy/envoy.yaml -l warning --component-log-level wasm:info >/dev/null

cleanup() {
  echo "--- envoy logs (tail) ---"
  docker logs "$name" 2>&1 | tail -40 || true
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Poll: the wasm VM instantiates at config load (before serving). A crashing
# module exits the process; a malformed one makes Envoy reject the config.
for _ in $(seq 1 20); do
  running="$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)"
  if [ "$running" != "true" ]; then
    code="$(docker inspect -f '{{.State.ExitCode}}' "$name" 2>/dev/null || echo '?')"
    echo "✗ FAIL: Envoy exited (code $code) — wasm module failed to load in V8"
    exit 1
  fi
  if curl -fsS http://localhost:10000/ >/dev/null 2>&1; then
    echo "✓ PASS: Envoy loaded the wasm VM and is serving"
    exit 0
  fi
  sleep 1
done

echo "✗ FAIL: Envoy did not become ready within 20s"
exit 1
