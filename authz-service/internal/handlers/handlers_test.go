package handlers

import (
	"encoding/json"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/types"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAuthzHandlerFailOpen verifies fail-open mode
func TestAuthzHandlerFailOpen(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	handler := NewAuthzHandler(log, m, true, nil, false, "all", nil) // fail_open=true, no WAF

	req := httptest.NewRequest("POST", "/v1/test", strings.NewReader(`{"test":"data"}`))
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	// Should return 200
	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	// Parse response
	var resp types.AuthzResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	// Should be allowed
	if !resp.Allowed {
		t.Error("Expected request to be allowed in fail-open mode")
	}
}

// TestAuthzHandlerFailClosed verifies fail-closed mode
func TestAuthzHandlerFailClosed(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	handler := NewAuthzHandler(log, m, false, nil, false, "all", nil) // fail_open=false, no WAF

	req := httptest.NewRequest("POST", "/v1/test", strings.NewReader(`{"test":"data"}`))
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	// Should return 200 (response format, not denial)
	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	// Parse response
	var resp types.AuthzResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	// Should be denied
	if resp.Allowed {
		t.Error("Expected request to be denied in fail-closed mode")
	}
}

// TestAuthzHandlerMaxBodySize verifies that body size limits don't affect streaming
// NOTE: Body is now streamed to WAF without reading in authz-service,
// so body size validation happens downstream (in WAF or backend)
func TestAuthzHandlerMaxBodySize(t *testing.T) {
	log := logger.New(logger.Options{Level: "debug"})
	m := metrics.New()
	handler := NewAuthzHandler(log, m, true, nil, false, "all", nil) // fail_open=true

	// Create large body
	largeBody := strings.Repeat("x", 200)
	req := httptest.NewRequest("POST", "/v1/test", strings.NewReader(largeBody))
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	// Should succeed in fail-open mode (body is streamed, not validated here)
	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200 (streaming mode), got %d", w.Code)
	}

	// Parse response
	var resp types.AuthzResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	// Should be allowed (fail-open mode)
	if !resp.Allowed {
		t.Error("Expected request to be allowed in fail-open mode")
	}
}

// TestAuthzHandlerMetrics verifies metrics tracking
func TestAuthzHandlerMetrics(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	handler := NewAuthzHandler(log, m, true, nil, false, "all", nil)

	// Make multiple requests; the x-grpc-type header makes protoLabel → "grpc".
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest("POST", "/v1/test", nil)
		req.Header.Set("X-Grpc-Type", "unary")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}

	// Scrape the Prometheus exposition and assert the allow counter (labels are
	// emitted in alphabetical order: decision, proto, reason).
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	want := `authz_requests_total{decision="allow",proto="grpc",reason="allow_all"} 5`
	if !strings.Contains(rec.Body.String(), want) {
		t.Errorf("expected metric %q in exposition, got:\n%s", want, rec.Body.String())
	}
}

// TestHealthHandler verifies health check
func TestHealthHandler(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	handler := NewHealthHandler(log, "v0.1.0-test")

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	// Should return 200
	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	// Parse response
	var resp map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	// Should have status field
	if resp["status"] != "healthy" {
		t.Errorf("Expected status 'healthy', got %v", resp["status"])
	}

	// Should report the build version
	if resp["version"] != "v0.1.0-test" {
		t.Errorf("Expected version 'v0.1.0-test', got %v", resp["version"])
	}
}

// TestAuthzHandlerDifferentMethods verifies multiple HTTP methods
func TestAuthzHandlerDifferentMethods(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	handler := NewAuthzHandler(log, m, true, nil, false, "all", nil)

	methods := []string{"GET", "POST", "PUT", "DELETE", "PATCH"}

	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/v1/test", nil)
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("Method %s: Expected status 200, got %d", method, w.Code)
			}
		})
	}
}

// TestAuthzHandlerEmptyBody verifies empty body handling
func TestAuthzHandlerEmptyBody(t *testing.T) {
	log := logger.New(logger.Options{Level: "debug"})
	m := metrics.New()
	handler := NewAuthzHandler(log, m, true, nil, false, "all", nil)

	req := httptest.NewRequest("POST", "/v1/test", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	// Should succeed with empty body
	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}
}

// BenchmarkAuthzHandler measures handler performance
func BenchmarkAuthzHandler(b *testing.B) {
	log := logger.New(logger.Options{Level: "error"}) // Minimal logging
	m := metrics.New()
	handler := NewAuthzHandler(log, m, true, nil, false, "all", nil)

	req := httptest.NewRequest("POST", "/v1/test", nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}

// BenchmarkAuthzHandlerWithBody measures handler with body
func BenchmarkAuthzHandlerWithBody(b *testing.B) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	handler := NewAuthzHandler(log, m, true, nil, false, "all", nil)

	body := `{"user":"test","action":"read","resource":"document"}`

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest("POST", "/v1/test", strings.NewReader(body))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}

// TestProtoLabel locks the coarse traffic-class mapping: grpc / websocket / json
// / other (no gRPC streaming sub-types at this layer).
func TestProtoLabel(t *testing.T) {
	cases := []struct {
		name        string
		grpcType    string
		trafficType string
		contentType string
		want        string
	}{
		{"grpc wins over content-type", "unary", "", "application/json", "grpc"},
		{"websocket", "", "websocket", "text/plain", "websocket"},
		{"json", "", "non_grpc", "application/json", "json"},
		{"json with charset", "", "non_grpc", "application/json; charset=utf-8", "json"},
		{"vendor +json", "", "non_grpc", "application/vnd.api+json", "json"},
		{"html is other", "", "non_grpc", "text/html", "other"},
		{"form is other", "", "non_grpc", "application/x-www-form-urlencoded", "other"},
		{"no headers is other", "", "", "", "other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/x", nil)
			if tc.grpcType != "" {
				r.Header.Set("X-Grpc-Type", tc.grpcType)
			}
			if tc.trafficType != "" {
				r.Header.Set("X-Authz-Traffic-Type", tc.trafficType)
			}
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			if got := protoLabel(r); got != tc.want {
				t.Errorf("protoLabel = %q, want %q", got, tc.want)
			}
		})
	}
}
