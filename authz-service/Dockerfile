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

# Build the application
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -ldflags '-w -s' -o authz-service ./cmd/server

# Runtime stage
FROM alpine:latest

# Install runtime dependencies
RUN apk --no-cache add ca-certificates

WORKDIR /app

# Copy binary from builder
COPY --from=builder /build/authz-service .

# Create descriptors directory
RUN mkdir -p /app/descriptors

# Expose ports: 8443 (authz, TLS) / 8080 (authz, plaintext h2c), 9090 (Prometheus metrics, plain HTTP)
EXPOSE 8443 8080 9090

# Set default environment variables.
# PORT is deliberately NOT set here: the binary defaults it from the serving
# mode (8443 when TLS_CERT_FILE/TLS_KEY_FILE are set, 8080 for plaintext h2c).
# Baking PORT=8443 into the image would pin the port regardless of mode.
ENV LOG_LEVEL=info \
    ENABLE_METRICS=true \
    METRICS_PORT=9090

# Run as non-root user for security
RUN addgroup -g 1000 appuser && \
    adduser -D -u 1000 -G appuser appuser && \
    chown -R appuser:appuser /app

USER appuser

CMD ["./authz-service"]
