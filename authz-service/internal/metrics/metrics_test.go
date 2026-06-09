package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestRecordDecision(t *testing.T) {
	m := New()
	m.RecordDecision(true, "grpc", "allow_all", time.Millisecond)
	m.RecordDecision(true, "grpc", "allow_all", time.Millisecond)
	m.RecordDecision(false, "rest", "waf_deny", 2*time.Millisecond)

	if got := testutil.ToFloat64(m.requests.WithLabelValues("allow", "grpc", "allow_all")); got != 2 {
		t.Errorf("allow/grpc/allow_all = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.requests.WithLabelValues("deny", "rest", "waf_deny")); got != 1 {
		t.Errorf("deny/rest/waf_deny = %v, want 1", got)
	}
}

func TestWAFResultsAndLatency(t *testing.T) {
	m := New()
	m.IncWAFResult(WAFAllow)
	m.IncWAFResult(WAFAllow)
	m.IncWAFResult(WAFShed)
	m.ObserveWAFLatency(WAFAllow, 3*time.Millisecond)

	if got := testutil.ToFloat64(m.wafResults.WithLabelValues(WAFAllow)); got != 2 {
		t.Errorf("waf allow = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.wafResults.WithLabelValues(WAFShed)); got != 1 {
		t.Errorf("waf shed = %v, want 1", got)
	}
}

func TestPanicCounter(t *testing.T) {
	m := New()
	m.IncPanic()
	if got := testutil.ToFloat64(m.panics); got != 1 {
		t.Errorf("panics = %v, want 1", got)
	}
}

type fakeWAF struct {
	inflight int64
	state    float64
}

func (f fakeWAF) Inflight() int64            { return f.inflight }
func (f fakeWAF) BreakerStateValue() float64 { return f.state }

func TestHandlerExposesMetrics(t *testing.T) {
	m := New()
	m.BindWAF(fakeWAF{inflight: 2, state: 2})
	m.RecordDecision(true, "grpc", "allow_all", time.Millisecond)

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := rec.Body.String()

	for _, want := range []string{
		"authz_requests_total",
		"authz_request_duration_seconds",
		"waf_inflight_requests 2",
		"waf_circuit_breaker_state 2",
		"go_goroutines",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
}

func TestConcurrentRecord(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				m.RecordDecision(true, "grpc", "allow_all", time.Microsecond)
			}
		}()
	}
	wg.Wait()
	if got := testutil.ToFloat64(m.requests.WithLabelValues("allow", "grpc", "allow_all")); got != 400 {
		t.Errorf("concurrent allow count = %v, want 400", got)
	}
}
