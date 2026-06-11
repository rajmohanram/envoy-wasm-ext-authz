package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
)

func TestReadinessHandler(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})

	tests := []struct {
		name     string
		ready    ReadinessFunc
		wantCode int
		wantStat string
	}{
		{"ready", func() (bool, string) { return true, "" }, http.StatusOK, "ready"},
		{"not_ready", func() (bool, string) { return false, "WAF circuit breaker open" }, http.StatusServiceUnavailable, "not_ready"},
		{"nil_check_is_ready", nil, http.StatusOK, "ready"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewReadinessHandler(log, tt.ready)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/health/ready", nil))

			if w.Code != tt.wantCode {
				t.Errorf("status = %d, want %d", w.Code, tt.wantCode)
			}
			var body map[string]any
			if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body["status"] != tt.wantStat {
				t.Errorf("status field = %v, want %q", body["status"], tt.wantStat)
			}
		})
	}
}
