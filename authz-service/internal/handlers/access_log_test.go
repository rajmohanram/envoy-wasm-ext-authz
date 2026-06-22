package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/waf"
)

// jsonLogger returns an info-level logger in json mode writing to buf.
func jsonLogger(t *testing.T, buf *bytes.Buffer) *logger.Logger {
	t.Helper()
	t.Setenv("LOG_FORMAT", "json")
	t.Setenv("LOG_ASYNC", "false")
	l := logger.New(logger.Options{Level: "info"})
	l.SetOutput(buf)
	return l
}

func TestAccessLogJSONAllow(t *testing.T) {
	var buf bytes.Buffer
	log := jsonLogger(t, &buf)
	h := NewAuthzHandler(log, metrics.New(), true, nil, false, "all") // fail-open, log all

	req := httptest.NewRequest(http.MethodPost, "/pkg.Svc/Method", nil)
	req.RemoteAddr = "10.0.0.5:54321"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	h.ServeHTTP(httptest.NewRecorder(), req)

	entry := decodeLog(t, buf.Bytes())
	wantFields(t, entry, map[string]any{
		"level":    "info",
		"event":    "authz_decision",
		"decision": "allow",
		"method":   "POST",
		"path":     "/pkg.Svc/Method",
		"xff":      "203.0.113.7",
		"message":  "authz allow",
	})
	// peer was removed from the access log.
	if _, ok := entry["peer"]; ok {
		t.Error("peer field should no longer be present")
	}
	// bytes_received / bytes_sent are always emitted.
	for _, f := range []string{"bytes_received", "bytes_sent"} {
		if _, ok := entry[f]; !ok {
			t.Errorf("missing %s field", f)
		}
	}
}

func TestAccessLogJSONDeny(t *testing.T) {
	var buf bytes.Buffer
	log := jsonLogger(t, &buf)
	// fail-closed without WAF -> deny by default.
	h := NewAuthzHandler(log, metrics.New(), false, nil, false, "deny")

	req := httptest.NewRequest(http.MethodPost, "/pkg.Svc/Method", nil)
	req.RemoteAddr = "10.0.0.5:54321"
	h.ServeHTTP(httptest.NewRecorder(), req)

	entry := decodeLog(t, buf.Bytes())
	wantFields(t, entry, map[string]any{
		"level":    "warn",
		"decision": "deny",
		"reason":   "WAF not enabled (fail_open=false)",
		"message":  "authz deny",
	})
	if _, ok := entry["duration_ms"]; !ok {
		t.Error("missing duration_ms field")
	}
}

// When a WAF verdict is obtained, the access log carries waf_response (the WAF's
// HTTP status), and the loopback hop is stripped from xff before the WAF call.
func TestAccessLogJSONWAFResponse(t *testing.T) {
	var buf bytes.Buffer
	log := jsonLogger(t, &buf)

	wafSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden) // 403 -> deny
	}))
	defer wafSrv.Close()

	wc := waf.NewClient(waf.Config{URL: wafSrv.URL, Timeout: 2 * time.Second}, log)
	h := NewAuthzHandler(log, metrics.New(), false, wc, true, "all") // fail-closed, WAF enabled, log all

	req := httptest.NewRequest(http.MethodPost, "/pkg.Svc/Method", nil)
	req.RemoteAddr = "127.0.0.1:55000"                          // authz's localhost hop
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 127.0.0.1") // real client + a loopback
	h.ServeHTTP(httptest.NewRecorder(), req)

	wantFields(t, decodeLog(t, buf.Bytes()), map[string]any{
		"decision":     "deny",
		"waf_response": float64(403),  // WAF HTTP status
		"xff":          "203.0.113.7", // 127.0.0.1 stripped before forwarding to WAF
	})
}

// decodeLog returns the access-log line (event=authz_decision) from output that
// may contain other JSON log lines.
func decodeLog(t *testing.T, b []byte) map[string]any {
	t.Helper()
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("log line is not valid JSON: %v\n%s", err, line)
		}
		if m["event"] == "authz_decision" {
			return m
		}
	}
	t.Fatalf("no authz_decision access-log line found in:\n%s", b)
	return nil
}

func wantFields(t *testing.T, got map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if got[k] != v {
			t.Errorf("field %q = %v, want %v", k, got[k], v)
		}
	}
}

// Every access-log line carries authz_direction: the X-Authz-Direction header
// (REST/WS) or, falling back, X-Grpc-Direction (gRPC).
func TestAccessLogIncludesDirection(t *testing.T) {
	var buf bytes.Buffer
	log := jsonLogger(t, &buf)
	h := NewAuthzHandler(log, metrics.New(), false, nil, false, "deny") // fail-closed -> deny

	req := httptest.NewRequest(http.MethodPost, "/pkg.Svc/Method", nil)
	req.Header.Set("X-Authz-Direction", "response")
	h.ServeHTTP(httptest.NewRecorder(), req)
	wantFields(t, decodeLog(t, buf.Bytes()), map[string]any{
		"decision":        "deny",
		"authz_direction": "response",
	})

	// gRPC stamps X-Grpc-Direction instead; the field falls back to it.
	buf.Reset()
	req2 := httptest.NewRequest(http.MethodPost, "/pkg.Svc/Method", nil)
	req2.Header.Set("X-Grpc-Direction", "request")
	h.ServeHTTP(httptest.NewRecorder(), req2)
	wantFields(t, decodeLog(t, buf.Bytes()), map[string]any{
		"authz_direction": "request",
	})
}
