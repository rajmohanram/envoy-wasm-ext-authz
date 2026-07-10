package waf

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
)

func newReq() *http.Request {
	return httptest.NewRequest("POST", "/pkg.Svc/Method", nil)
}

func TestDecideAllowAndDeny(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	for _, tc := range []struct {
		status      int
		wantAllowed bool
	}{
		{http.StatusOK, true},
		{http.StatusForbidden, false},
		{http.StatusInternalServerError, false},
	} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
		}))
		client := NewClient(Config{URL: ts.URL, Timeout: 2 * time.Second}, log)
		got, err := client.Decide(newReq())
		ts.Close()
		if err != nil {
			t.Fatalf("status %d: unexpected error: %v", tc.status, err)
		}
		if IsAllowed(got) != tc.wantAllowed {
			t.Errorf("status %d: IsAllowed=%v, want %v", tc.status, IsAllowed(got), tc.wantAllowed)
		}
	}
}

func TestSemaphoreShedsWhenSaturated(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})

	// The WAF handler signals when a call is in flight, then blocks on release —
	// so the single permit is provably held while we test the second call.
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client := NewClient(Config{URL: ts.URL, Timeout: 5 * time.Second, MaxConcurrency: 1}, log)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = client.Decide(newReq())
	}()

	<-entered // first call has acquired the permit and is in flight

	// A second call must shed immediately rather than block.
	done := make(chan error, 1)
	go func() {
		_, err := client.Decide(newReq())
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrOverloaded) {
			t.Errorf("expected ErrOverloaded when saturated, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second call blocked instead of shedding")
	}

	close(release) // let the held call finish
	wg.Wait()
}

// erroringReader always fails on Read, simulating a client that aborts an upload
// (or exceeds the inbound body-size limit) mid-stream.
type erroringReader struct{}

func (erroringReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// An inbound-body read failure is a CLIENT fault, not a WAF fault: it returns
// ErrInboundBody and must NOT count against the circuit breaker.
func TestBreakerIgnoresInboundBodyError(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client := NewClient(Config{
		URL:     ts.URL,
		Timeout: 2 * time.Second,
		Breaker: BreakerConfig{Enabled: true, MaxFailures: 2, OpenTimeout: time.Minute},
	}, log)

	// Drive well past MaxFailures with inbound-body failures.
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest("POST", "/pkg.Svc/Method", erroringReader{})
		req.ContentLength = 100 // declare a length so the transport attempts the body
		_, err := client.Decide(req)
		if !errors.Is(err, ErrInboundBody) {
			t.Fatalf("call %d: want ErrInboundBody, got %v", i, err)
		}
	}
	// The breaker must still be closed — inbound errors don't reflect WAF health.
	if !client.Ready() {
		t.Fatal("breaker opened on inbound-body errors; they must be excluded")
	}
}

func TestCircuitBreakerOpensAndShortCircuits(t *testing.T) {
	log := logger.New(logger.Options{Level: "error"})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts.Close() // unreachable → every call is a transport failure

	client := NewClient(Config{
		URL:     ts.URL,
		Timeout: 200 * time.Millisecond,
		Breaker: BreakerConfig{Enabled: true, MaxFailures: 3, OpenTimeout: time.Minute},
	}, log)

	if !client.Ready() {
		t.Fatal("breaker should start closed (ready)")
	}

	// Drive enough consecutive failures to trip the breaker.
	for i := 0; i < 3; i++ {
		if _, err := client.Decide(newReq()); err == nil {
			t.Fatalf("call %d: expected error from unreachable WAF", i)
		}
	}

	// Next call should short-circuit with ErrCircuitOpen (fast, no dial attempt).
	start := time.Now()
	_, err := client.Decide(newReq())
	if !errors.Is(err, ErrCircuitOpen) {
		t.Errorf("expected ErrCircuitOpen once tripped, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("open breaker should short-circuit quickly, took %v", elapsed)
	}
	if client.Ready() {
		t.Error("Ready() should be false while breaker is open")
	}
}
