package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// readAllHandler reads the whole body and reports 413 if the body reader errors
// (which is what http.MaxBytesReader does when the limit is exceeded).
var readAllHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if _, err := io.ReadAll(r.Body); err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	w.WriteHeader(http.StatusOK)
})

func TestBodyLimitExceeded(t *testing.T) {
	h := BodyLimit(10)(readAllHandler)
	req := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 100)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413 for oversized body, got %d", w.Code)
	}
}

func TestBodyLimitWithinLimit(t *testing.T) {
	h := BodyLimit(1000)(readAllHandler)
	req := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 100)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for body within limit, got %d", w.Code)
	}
}

func TestBodyLimitDisabled(t *testing.T) {
	// maxBytes <= 0 disables the limit (pass-through); large body is accepted.
	h := BodyLimit(0)(readAllHandler)
	req := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 100000)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 with limit disabled, got %d", w.Code)
	}
}
