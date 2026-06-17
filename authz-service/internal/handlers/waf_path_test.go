package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/types"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/waf"
)

// newFakeWAF returns a test server that replies with the given status code and
// captures the last x-internal-authz header it saw, to validate forwarding.
func newFakeWAF(t *testing.T, status int, sawMarker *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sawMarker != nil {
			*sawMarker = r.Header.Get("x-internal-authz")
		}
		w.WriteHeader(status)
	}))
}

func decodeDecision(t *testing.T, body string) types.AuthzResponse {
	t.Helper()
	var resp types.AuthzResponse
	if err := json.NewDecoder(strings.NewReader(body)).Decode(&resp); err != nil {
		t.Fatalf("decode decision: %v (body=%q)", err, body)
	}
	return resp
}

// TestAuthzHandlerWAFAllow verifies the fail-closed + WAF path allows on 2xx and
// that the request is forwarded with the internal marker.
func TestAuthzHandlerWAFAllow(t *testing.T) {
	var marker string
	ts := newFakeWAF(t, http.StatusOK, &marker)
	defer ts.Close()

	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	client := waf.NewClient(waf.Config{URL: ts.URL, Timeout: 5 * time.Second}, log)
	handler := NewAuthzHandler(log, m, false, client, true, "all", nil)

	req := httptest.NewRequest("POST", "/pkg.Svc/Method", strings.NewReader(`{"x":1}`))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	resp := decodeDecision(t, w.Body.String())
	if !resp.Allowed {
		t.Errorf("expected allowed on WAF 200, got denied (reason=%q)", resp.Reason)
	}
	if marker != "true" {
		t.Errorf("expected x-internal-authz=true forwarded to WAF, got %q", marker)
	}
}

// TestAuthzHandlerWAFDeny verifies the fail-closed + WAF path denies on 4xx/5xx.
func TestAuthzHandlerWAFDeny(t *testing.T) {
	ts := newFakeWAF(t, http.StatusForbidden, nil)
	defer ts.Close()

	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	client := waf.NewClient(waf.Config{URL: ts.URL, Timeout: 5 * time.Second}, log)
	handler := NewAuthzHandler(log, m, false, client, true, "all", nil)

	req := httptest.NewRequest("POST", "/pkg.Svc/Method", strings.NewReader(`{"x":1}`))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	resp := decodeDecision(t, w.Body.String())
	if resp.Allowed {
		t.Errorf("expected denied on WAF 403, got allowed (reason=%q)", resp.Reason)
	}
}

// TestAuthzHandlerWAFUnavailable verifies fail-open vs fail-closed fallback when
// the WAF cannot be reached.
func TestAuthzHandlerWAFUnavailable(t *testing.T) {
	ts := newFakeWAF(t, http.StatusOK, nil)
	ts.Close() // immediately closed → unreachable

	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()

	// fail-open: unreachable WAF should allow.
	openClient := waf.NewClient(waf.Config{URL: ts.URL, Timeout: 1 * time.Second}, log)
	openHandler := NewAuthzHandler(log, m, true, openClient, true, "all", nil)
	w := httptest.NewRecorder()
	openHandler.ServeHTTP(w, httptest.NewRequest("POST", "/pkg.Svc/Method", nil))
	if !decodeDecision(t, w.Body.String()).Allowed {
		t.Error("fail-open: expected allow when WAF unreachable")
	}

	// fail-closed: unreachable WAF should deny.
	closedClient := waf.NewClient(waf.Config{URL: ts.URL, Timeout: 1 * time.Second}, log)
	closedHandler := NewAuthzHandler(log, m, false, closedClient, true, "all", nil)
	w = httptest.NewRecorder()
	closedHandler.ServeHTTP(w, httptest.NewRequest("POST", "/pkg.Svc/Method", nil))
	if decodeDecision(t, w.Body.String()).Allowed {
		t.Error("fail-closed: expected deny when WAF unreachable")
	}
}

// BenchmarkAuthzHandlerWAFAllow measures the fail-closed + WAF allow path,
// including the WAF forwarding (Decide). Run with -benchmem to track allocs/op.
func BenchmarkAuthzHandlerWAFAllow(b *testing.B) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	log := logger.New(logger.Options{Level: "error"})
	m := metrics.New()
	client := waf.NewClient(waf.Config{URL: ts.URL, Timeout: 5 * time.Second}, log)
	handler := NewAuthzHandler(log, m, false, client, true, "deny", nil) // deny-only: allow path logs nothing

	body := `{"user":"test","action":"read","resource":"document"}`

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest("POST", "/pkg.Svc/Method", strings.NewReader(body))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
	}
}
