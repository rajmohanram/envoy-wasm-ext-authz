package handlers

import (
	"net/http/httptest"
	"testing"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
)

func newXFFHandler() *AuthzHandler {
	return NewAuthzHandler(logger.New(logger.Options{Level: "error"}), metrics.New(), true, nil, false, "off")
}

func TestPrepareXFFForWAF(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		existing   string
		want       string
	}{
		{"ipv4", "10.0.0.5:1234", "", "10.0.0.5"},
		{"ipv6", "[2001:db8::1]:54321", "", "2001:db8::1"},
		{"appends_to_chain", "10.0.0.5:1234", "1.2.3.4", "1.2.3.4, 10.0.0.5"},
		// Loopback hops carry no client info for the WAF: not appended, and any
		// already in the chain are stripped.
		{"ipv4_loopback_not_appended", "127.0.0.1:8080", "", ""},
		{"ipv6_loopback_not_appended", "[::1]:443", "", ""},
		{"strips_loopback_from_chain", "10.0.0.5:1234", "1.2.3.4, 127.0.0.1", "1.2.3.4, 10.0.0.5"},
		// The real stage case: authz receives over 127.0.0.1, real client IPs in XFF.
		{"stage_localhost_hop", "127.0.0.1:55986", "10.12.11.53, 10.81.25.37", "10.12.11.53, 10.81.25.37"},
	}

	h := newXFFHandler()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/pkg.Svc/Method", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.existing != "" {
				req.Header.Set("X-Forwarded-For", tt.existing)
			}

			h.prepareXFFForWAF(req)

			if got := req.Header.Get("X-Forwarded-For"); got != tt.want {
				t.Errorf("X-Forwarded-For = %q, want %q", got, tt.want)
			}
		})
	}
}
