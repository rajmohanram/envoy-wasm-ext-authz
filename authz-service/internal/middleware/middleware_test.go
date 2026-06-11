package middleware

import (
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// panicsTotal scrapes the authz_panics_total counter from the metrics handler.
func panicsTotal(t *testing.T, m *metrics.Metrics) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, "authz_panics_total ") {
			fields := strings.Fields(line)
			v, _ := strconv.ParseFloat(fields[len(fields)-1], 64)
			return v
		}
	}
	return 0
}

// TestPanicRecovery verifies panic recovery middleware
func TestPanicRecovery(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()

	// Handler that panics
	panicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("test panic")
	})

	// Wrap with panic recovery
	handler := PanicRecovery(log, m)(panicHandler)

	// Make request
	req := httptest.NewRequest("GET", "/test", nil)
	w := httptest.NewRecorder()

	// Should not panic
	handler.ServeHTTP(w, req)

	// Should return 500
	if w.Code != http.StatusInternalServerError {
		t.Errorf("Expected status 500, got %d", w.Code)
	}

	// Should count the recovered panic
	if got := panicsTotal(t, m); got != 1 {
		t.Errorf("Expected panic count 1, got %v", got)
	}
}

// TestPanicRecoveryNoPanic verifies normal operation
func TestPanicRecoveryNoPanic(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()

	// Normal handler
	normalHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("success")); err != nil {
			t.Errorf("Failed to write response: %v", err)
		}
	})

	// Wrap with panic recovery
	handler := PanicRecovery(log, m)(normalHandler)

	// Make request
	req := httptest.NewRequest("GET", "/test", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	// Should return 200
	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	// Should not count a panic
	if got := panicsTotal(t, m); got != 0 {
		t.Errorf("Expected panic count 0, got %v", got)
	}

	// Should have correct body
	if w.Body.String() != "success" {
		t.Errorf("Expected body 'success', got '%s'", w.Body.String())
	}
}

// TestPanicRecoveryMultiplePanics verifies multiple panics are handled
func TestPanicRecoveryMultiplePanics(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()

	// Handler that panics
	panicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("panic " + r.URL.Path)
	})

	// Wrap with panic recovery
	handler := PanicRecovery(log, m)(panicHandler)

	// Make multiple requests
	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest("GET", "/test", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusInternalServerError {
			t.Errorf("Request %d: Expected status 500, got %d", i, w.Code)
		}
	}

	// Should have counted 5 panics
	if got := panicsTotal(t, m); got != 5 {
		t.Errorf("Expected panic count 5, got %v", got)
	}
}

// TestPanicRecoveryDifferentPanicTypes verifies handling of different panic types
func TestPanicRecoveryDifferentPanicTypes(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()

	tests := []struct {
		name       string
		panicValue interface{}
	}{
		{"String panic", "string panic"},
		{"Error panic", http.ErrAbortHandler},
		{"Int panic", 42},
		{"Nil panic", nil},
		{"Struct panic", struct{ msg string }{"panic"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := PanicRecovery(log, m)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				panic(tt.panicValue)
			}))

			req := httptest.NewRequest("GET", "/test", nil)
			w := httptest.NewRecorder()

			// Should not panic to test runner
			handler.ServeHTTP(w, req)

			if w.Code != http.StatusInternalServerError {
				t.Errorf("Expected status 500, got %d", w.Code)
			}
		})
	}
}

// BenchmarkPanicRecovery measures panic recovery overhead (normal case)
func BenchmarkPanicRecovery(b *testing.B) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()

	handler := PanicRecovery(log, m)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/test", nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}

// BenchmarkPanicRecoveryWithPanic measures panic recovery overhead (panic case)
func BenchmarkPanicRecoveryWithPanic(b *testing.B) {
	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()

	handler := PanicRecovery(log, m)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("benchmark panic")
	}))

	req := httptest.NewRequest("GET", "/test", nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}
