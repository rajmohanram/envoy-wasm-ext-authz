// Package middleware provides HTTP middleware components for the authorization service.
//
// Following the KISS (Keep It Simple, Stupid) principle, this package implements
// only panic recovery middleware. Other common middleware concerns like rate limiting,
// request IDs, and access logging are deliberately delegated to Envoy proxy for:
//   - Reduced complexity in the application layer
//   - Centralized infrastructure concerns
//   - Better separation of responsibilities
//   - Improved performance (handled at proxy layer)
//
// The panic recovery middleware ensures the service remains available even when
// unexpected panics occur, logging full stack traces for debugging while returning
// safe error responses to clients.
package middleware

import (
	"fmt"
	"net/http"
	"os"
	"runtime/debug"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
)

// PanicRecovery returns a middleware handler that recovers from panics in HTTP handlers.
// When a panic occurs:
//  1. The panic value and full stack trace are logged at ERROR level
//  2. The error counter is incremented in metrics
//  3. A generic 500 Internal Server Error is returned to the client
//
// This prevents service crashes while avoiding exposure of internal details to clients.
// The middleware is thread-safe and can be used with concurrent request handlers.
//
// Example usage:
//
//	handler := middleware.PanicRecovery(log, metrics)(myHandler)
//	http.ListenAndServe(":8080", handler)
func PanicRecovery(log *logger.Logger, m *metrics.Metrics) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if err := recover(); err != nil {
					stack := debug.Stack()

					// Write directly to stderr FIRST so the trace is never lost: the
					// async logger drops on buffer overflow, and a panic under load is
					// exactly when the buffer is full and the trace matters most.
					fmt.Fprintf(os.Stderr, "PANIC RECOVERED: %v\n%s\n", err, stack)

					// Also emit via the structured logger for normal log pipelines.
					log.Error("PANIC RECOVERED: %v", err)
					log.Error("Stack trace:\n%s", string(stack))

					// Count the recovered panic
					m.IncPanic()

					// Return 500 error to client (don't expose internal details)
					http.Error(w, "Internal server error", http.StatusInternalServerError)
				}
			}()

			next.ServeHTTP(w, r)
		})
	}
}

// BodyLimit returns middleware that caps the request body size to maxBytes by
// wrapping it in http.MaxBytesReader. Reads beyond the limit fail, protecting
// the service (and the downstream WAF) from oversized-body DoS. A maxBytes of 0
// or less disables the limit (pass-through). Bodies that are never read (e.g.
// fail-open mode) are unaffected.
func BodyLimit(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if maxBytes <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}
