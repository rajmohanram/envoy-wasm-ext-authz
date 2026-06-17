package handlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
)

// A fail-closed handler with WAF "enabled" but a nil client: an exempt path must
// be allowed WITHOUT reaching the WAF (a nil client would panic if called), so a
// clean allow proves the exemption short-circuits callWAF.
func TestExemptPathAllowsWithoutWAF(t *testing.T) {
	var buf bytes.Buffer
	log := jsonLogger(t, &buf)
	h := NewAuthzHandler(log, metrics.New(), false, nil, true, "deny",
		[]string{"/uos.UniversalOrchestrationService/SendLogs"})

	req := httptest.NewRequest(http.MethodPost, "/uos.UniversalOrchestrationService/SendLogs", nil)
	req.RemoteAddr = "127.0.0.1:45912"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req) // must not panic (WAF client is nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"allowed":true`)) {
		t.Errorf("body = %s, want allowed:true", rec.Body.String())
	}

	// Exemptions are always access-logged (even in deny-only mode) as decision=exempt.
	entry := decodeLog(t, buf.Bytes())
	wantFields(t, entry, map[string]any{
		"decision": "exempt",
		"reason":   reasonWAFExempt,
		"path":     "/uos.UniversalOrchestrationService/SendLogs",
	})
}

// Exemption matches the canonical gRPC method via X-Grpc-Path even when the
// request :path differs (HTTP-annotated method rewrite).
func TestExemptMatchesXGrpcPath(t *testing.T) {
	var buf bytes.Buffer
	log := jsonLogger(t, &buf)
	h := NewAuthzHandler(log, metrics.New(), false, nil, true, "all",
		[]string{"/uos.UniversalOrchestrationService/GetProfileCall"})

	req := httptest.NewRequest(http.MethodPost, "/v1/profile", nil) // rewritten REST path
	req.Header.Set("X-Grpc-Path", "/uos.UniversalOrchestrationService/GetProfileCall")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"allowed":true`)) {
		t.Fatalf("expected exempt allow; status=%d body=%s", rec.Code, rec.Body.String())
	}
	entry := decodeLog(t, buf.Bytes())
	if entry["decision"] != "exempt" {
		t.Errorf("decision = %v, want exempt", entry["decision"])
	}
}

// SetDynamic hot-swaps the exemption set: a path not exempt before becomes
// exempt after, without rebuilding the handler.
func TestSetDynamicSwapsExemptList(t *testing.T) {
	log := jsonLogger(t, &bytes.Buffer{})
	h := NewAuthzHandler(log, metrics.New(), true, nil, false, "off", nil)

	req := httptest.NewRequest(http.MethodPost, "/svc/Method", nil)
	if h.isExempt(h.dyn.Load(), req) {
		t.Fatal("path should not be exempt initially")
	}
	h.SetDynamic(true, "off", []string{"/svc/Method"})
	if !h.isExempt(h.dyn.Load(), req) {
		t.Fatal("path should be exempt after SetDynamic")
	}
}
