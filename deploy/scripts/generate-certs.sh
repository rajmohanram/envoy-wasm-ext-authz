#!/usr/bin/env bash
# Generate self-signed TLS certificates for the sample deployment.
#
# FOR LOCAL/DEV USE ONLY. Do not commit the output — deploy/.gitignore excludes
# certs/ and *.pem. Use certificates from a real CA in production.
#
# Each service gets a cert whose CN/SAN matches the hostname other services use
# to reach it (Envoy clusters and the WASM authz_service_authority rely on this).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_ROOT="${SCRIPT_DIR}/../certs"
DAYS=365

# service-name : cert-basename
SERVICES=(
  "envoy:server"
  "authz-service:server"
  "grpc-backend:server"
)

gen_cert() {
  local cn="$1" out_dir="$2" base="$3"
  mkdir -p "$out_dir"
  openssl req -x509 -nodes -days "$DAYS" -newkey rsa:2048 \
    -keyout "${out_dir}/${base}-key.pem" \
    -out "${out_dir}/${base}-cert.pem" \
    -subj "/CN=${cn}" \
    -addext "subjectAltName=DNS:${cn},DNS:localhost" >/dev/null 2>&1
  echo "  ✓ ${cn} -> ${out_dir}/${base}-{cert,key}.pem"
}

echo "Generating self-signed certificates (dev only) under ${CERT_ROOT} ..."
for entry in "${SERVICES[@]}"; do
  svc="${entry%%:*}"
  base="${entry##*:}"
  gen_cert "$svc" "${CERT_ROOT}/${svc}" "$base"
done

echo "Done. These files are gitignored and must never be committed."
