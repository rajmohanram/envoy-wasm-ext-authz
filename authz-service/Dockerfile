# Build stage
FROM golang:1.26-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates

WORKDIR /build

# Copy go mod files
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the application (VERSION injected into main.Version; matches the release CI)
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -ldflags "-w -s -X main.Version=${VERSION}" -o authz-service ./cmd/server

# Runtime stage
FROM alpine:latest

# Install runtime dependencies
RUN apk --no-cache add ca-certificates curl

WORKDIR /app

# Copy binary from builder
COPY --from=builder /build/authz-service .

# Create descriptors and config directories
RUN mkdir -p /app/descriptors /app/config

# Ship the documented example config as a reference (not loaded unless mounted/copied to CONFIG_FILE).
COPY authz-config.example.yaml /app/authz-config.example.yaml

# Expose ports: 8443 (authz, TLS) / 8080 (authz, plaintext h2c), 9090 (Prometheus metrics, plain HTTP)
EXPOSE 8443 8080 9090

# Config source: defaults < YAML at CONFIG_FILE (if it exists) < env vars.
# Mount a config at /app/config/authz-config.yaml and edit + `docker restart` to
# apply changes without recreating the container. No config defaults are baked
# as ENV here — that would shadow the YAML under env-override precedence; the
# binary holds the production-safe defaults. (PORT also stays unset so it can be
# derived from the serving mode.)
ENV CONFIG_FILE=/app/config/authz-config.yaml

# Run as non-root user for security
RUN addgroup -g 1000 appuser && \
    adduser -D -u 1000 -G appuser appuser && \
    chown -R appuser:appuser /app

USER appuser

CMD ["./authz-service"]
