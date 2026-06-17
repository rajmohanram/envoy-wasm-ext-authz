// Package metrics provides Prometheus instrumentation for the authorization
// service. It is deliberately small and low-cardinality so operators get good
// visibility (decision/latency breakdowns, WAF health, runtime) without metric
// or log overload.
//
// Exposed series (plus the standard Go runtime and process collectors):
//
//	authz_requests_total{decision,proto,reason}   - final verdicts returned to Envoy
//	authz_request_duration_seconds{decision,proto} - handler latency (Envoy-facing), histogram
//	authz_operation_state{mode}                - operating posture, {mode="fail-open"|"fail-close"} 1/0
//	authz_panics_total                         - recovered handler panics
//	waf_requests_total{result}                 - WAF outcomes (allow/deny/error/shed/circuit_open)
//	waf_request_duration_seconds{result}       - WAF call latency (authz->WAF), histogram
//	waf_requests_timed_out                     - WAF calls that timed out (subset of result=error)
//	waf_inflight_requests                      - in-flight WAF calls (gauge, when WAF enabled)
//	waf_circuit_breaker_state                  - 0 closed / 1 half-open / 2 open (gauge)
//
// The proto label is the coarse traffic class — grpc, websocket, json, other —
// deliberately NOT the wasm filter's per-gRPC-subtype breakdown.
//
// Latency percentiles (p50/p95/p99) come from the histograms via PromQL, so a
// single metric replaces the old running-average and is far more diagnosable.
package metrics

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// latencyBuckets spans sub-millisecond authz decisions to multi-second WAF
// timeouts, giving useful p50/p95/p99 resolution across that range.
var latencyBuckets = []float64{
	0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5,
}

// WAF result label values.
const (
	WAFAllow       = "allow"
	WAFDeny        = "deny"
	WAFError       = "error"
	WAFShed        = "shed"
	WAFCircuitOpen = "circuit_open"
)

// Fixed label tuples for the pre-resolved hot-path metric handles (A1).
type drpKey struct{ decision, proto, reason string }
type dpKey struct{ decision, proto string }

// Metrics holds the Prometheus collectors and their private registry.
type Metrics struct {
	reg            *prometheus.Registry
	requests       *prometheus.CounterVec
	duration       *prometheus.HistogramVec
	operationState *prometheus.GaugeVec
	panics         prometheus.Counter
	wafResults     *prometheus.CounterVec
	wafDuration    *prometheus.HistogramVec
	wafTimeouts    prometheus.Counter

	// A1: per-request metric handles resolved once in New() and read-only after,
	// so the hot path does a lock-free map read + atomic Inc/Observe instead of a
	// CounterVec/HistogramVec RWMutex + label hash on every call. Any label combo
	// missing from the maps falls back to the Vec, so correctness never depends on
	// the pre-resolution being exhaustive.
	requestsByKey  map[drpKey]prometheus.Counter
	durationByKey  map[dpKey]prometheus.Observer
	wafResultByKey map[string]prometheus.Counter
	wafDurByKey    map[string]prometheus.Observer
}

// New creates the metric set on a private registry (no global state), including
// the standard Go runtime and process collectors.
func New() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authz_requests_total",
			Help: "Authorization decisions returned to Envoy, by decision, protocol, and reason.",
		}, []string{"decision", "proto", "reason"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "authz_request_duration_seconds",
			Help:    "Authorization request handling latency (Envoy-facing), by decision and protocol.",
			Buckets: latencyBuckets,
		}, []string{"decision", "proto"}),
		operationState: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "authz_operation_state",
			Help: "Operating posture: the active mode series is 1, the other 0 (mode=fail-open|fail-close).",
		}, []string{"mode"}),
		panics: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "authz_panics_total",
			Help: "Total recovered panics in HTTP handlers.",
		}),
		wafResults: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "waf_requests_total",
			Help: "WAF outcomes: allow, deny, error, shed, circuit_open.",
		}, []string{"result"}),
		wafDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "waf_request_duration_seconds",
			Help:    "WAF call latency (authz-service to WAF), by result.",
			Buckets: latencyBuckets,
		}, []string{"result"}),
		wafTimeouts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "waf_requests_timed_out",
			Help: "WAF calls that failed because they timed out (a subset of waf_requests_total{result=\"error\"}).",
		}),
	}

	m.reg.MustRegister(
		m.requests, m.duration, m.operationState, m.panics,
		m.wafResults, m.wafDuration, m.wafTimeouts,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	m.buildHotHandles()
	return m
}

// buildHotHandles pre-resolves the per-request metric children for every label
// combination, once, so the hot path is a lock-free map read (A1). Pre-creating
// the series also pre-warms them (no missing-series gaps in dashboards/alerts).
func (m *Metrics) buildHotHandles() {
	decisions := []string{"allow", "deny"}
	protos := []string{"grpc", "websocket", "json", "other"}
	// Mirrors metricReason's output set in the handlers package.
	reasons := []string{
		"allow_all", "waf_exempt", "waf_disabled", "waf_circuit_open", "waf_overloaded",
		"waf_unavailable", "waf_allow", "waf_deny", "allow", "deny",
	}
	results := []string{WAFAllow, WAFDeny, WAFError, WAFShed, WAFCircuitOpen}

	m.requestsByKey = make(map[drpKey]prometheus.Counter, len(decisions)*len(protos)*len(reasons))
	m.durationByKey = make(map[dpKey]prometheus.Observer, len(decisions)*len(protos))
	for _, d := range decisions {
		for _, p := range protos {
			m.durationByKey[dpKey{d, p}] = m.duration.WithLabelValues(d, p)
			for _, rs := range reasons {
				m.requestsByKey[drpKey{d, p, rs}] = m.requests.WithLabelValues(d, p, rs)
			}
		}
	}
	m.wafResultByKey = make(map[string]prometheus.Counter, len(results))
	m.wafDurByKey = make(map[string]prometheus.Observer, len(results))
	for _, r := range results {
		m.wafResultByKey[r] = m.wafResults.WithLabelValues(r)
		m.wafDurByKey[r] = m.wafDuration.WithLabelValues(r)
	}
}

// SetOperationState publishes the service's fail-open/fail-closed posture as a
// labeled gauge (authz_operation_state{mode="fail-open"|"fail-close"}): the
// active mode is set to 1 and the other to 0. Called once at startup; the mode
// is config-fixed for the process lifetime.
func (m *Metrics) SetOperationState(failOpen bool) {
	open, closed := 0.0, 1.0
	if failOpen {
		open, closed = 1.0, 0.0
	}
	m.operationState.WithLabelValues("fail-open").Set(open)
	m.operationState.WithLabelValues("fail-close").Set(closed)
}

// RecordDecision records the final verdict returned to Envoy and its latency.
// proto is the coarse traffic class ("grpc", "websocket", "json", "other") and
// reason is a low-cardinality category (e.g. "allow_all", "waf_deny").
func (m *Metrics) RecordDecision(allowed bool, proto, reason string, d time.Duration) {
	decision := "deny"
	if allowed {
		decision = "allow"
	}
	if c := m.requestsByKey[drpKey{decision, proto, reason}]; c != nil {
		c.Inc()
	} else {
		m.requests.WithLabelValues(decision, proto, reason).Inc()
	}
	if o := m.durationByKey[dpKey{decision, proto}]; o != nil {
		o.Observe(d.Seconds())
	} else {
		m.duration.WithLabelValues(decision, proto).Observe(d.Seconds())
	}
}

// IncWAFResult counts a WAF outcome (one of the WAF* constants).
func (m *Metrics) IncWAFResult(result string) {
	if c := m.wafResultByKey[result]; c != nil {
		c.Inc()
	} else {
		m.wafResults.WithLabelValues(result).Inc()
	}
}

// IncWAFTimeout counts a WAF call that failed because it timed out. This is a
// drill-down of waf_requests_total{result="error"} — a timed-out call also
// increments the generic error result, so the error total stays complete.
func (m *Metrics) IncWAFTimeout() {
	m.wafTimeouts.Inc()
}

// ObserveWAFLatency records the latency of a WAF call that actually reached the
// WAF (allow/deny/error) — not shed/circuit_open, which never call out.
func (m *Metrics) ObserveWAFLatency(result string, d time.Duration) {
	if o := m.wafDurByKey[result]; o != nil {
		o.Observe(d.Seconds())
	} else {
		m.wafDuration.WithLabelValues(result).Observe(d.Seconds())
	}
}

// IncPanic counts a recovered handler panic.
func (m *Metrics) IncPanic() {
	m.panics.Inc()
}

// WAFProvider exposes live WAF client state for gauges.
type WAFProvider interface {
	Inflight() int64
	BreakerStateValue() float64
}

// BindWAF registers gauges that read live WAF client state. Call once, after the
// WAF client is created and only when the WAF is enabled.
func (m *Metrics) BindWAF(p WAFProvider) {
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "waf_inflight_requests",
		Help: "In-flight WAF calls.",
	}, func() float64 { return float64(p.Inflight()) }))
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "waf_circuit_breaker_state",
		Help: "WAF circuit breaker state: 0 closed, 1 half-open, 2 open.",
	}, p.BreakerStateValue))
}

// Handler returns the Prometheus exposition handler for /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}
