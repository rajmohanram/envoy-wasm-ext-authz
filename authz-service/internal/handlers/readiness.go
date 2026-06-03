package handlers

import (
	"net/http"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
)

// ReadinessFunc reports whether the service is ready to serve traffic. When not
// ready it returns a short reason for diagnostics. It must be cheap and
// non-blocking — it is called on every readiness probe.
type ReadinessFunc func() (ready bool, reason string)

// ReadinessHandler serves a readiness probe. Unlike liveness (process up), this
// reflects whether the service can currently make correct authorization
// decisions — e.g. in fail-closed mode it reports not-ready while the WAF
// circuit breaker is open, so orchestrators route traffic away from a node that
// can only deny.
type ReadinessHandler struct {
	logger *logger.Logger
	ready  ReadinessFunc
}

// NewReadinessHandler creates a readiness handler driven by the given check.
// A nil check is treated as always-ready.
func NewReadinessHandler(log *logger.Logger, ready ReadinessFunc) *ReadinessHandler {
	if ready == nil {
		ready = func() (bool, string) { return true, "" }
	}
	return &ReadinessHandler{logger: log, ready: ready}
}

// ServeHTTP returns 200 with {"status":"ready"} when ready, or 503 with
// {"status":"not_ready","reason":...} otherwise.
func (h *ReadinessHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ready, reason := h.ready()
	if ready {
		sendJSONResponse(w, h.logger, http.StatusOK, map[string]any{
			"status":    "ready",
			"timestamp": time.Now().Unix(),
			"service":   "grpc-authz-service",
		})
		return
	}

	h.logger.Warn("Readiness check failed: %s", reason)
	sendJSONResponse(w, h.logger, http.StatusServiceUnavailable, map[string]any{
		"status":    "not_ready",
		"reason":    reason,
		"timestamp": time.Now().Unix(),
		"service":   "grpc-authz-service",
	})
}
