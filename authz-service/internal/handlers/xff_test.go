package handlers

import (
	"net/http/httptest"
	"testing"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
)

func newXFFHandler() *AuthzHandler {
	return NewAuthzHandler(logger.New(logger.Options{Level: "error"}), metrics.New(), true, nil, false, "off", nil)
}

func TestAppendClientIPToXFF(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		existing   string
		want       string
	}{
		{"ipv4", "10.0.0.5:1234", "", "10.0.0.5"},
		{"ipv6", "[2001:db8::1]:54321", "", "2001:db8::1"},
		{"ipv6_loopback", "[::1]:443", "", "::1"},
		{"appends_to_chain", "10.0.0.5:1234", "1.2.3.4", "1.2.3.4, 10.0.0.5"},
	}

	h := newXFFHandler()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/pkg.Svc/Method", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.existing != "" {
				req.Header.Set("X-Forwarded-For", tt.existing)
			}

			h.appendClientIPToXFF(req)

			if got := req.Header.Get("X-Forwarded-For"); got != tt.want {
				t.Errorf("X-Forwarded-For = %q, want %q", got, tt.want)
			}
		})
	}
}
