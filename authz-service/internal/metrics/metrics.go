// Package metrics provides Prometheus instrumentation for the authorization
// service. It is deliberately small and low-cardinality so operators get good
// visibility (decision/latency breakdowns, WAF health, runtime) without metric
// or log overload.
//
// Exposed series (plus the standard Go runtime and process collectors):
//
//	authz_requests_total{decision,proto,reason}   - final verdicts returned to Envoy
//	authz_request_duration_seconds{decision,proto} - handler latency (Envoy-facing), histogram
//	authz_panics_total                         - recovered handler panics
//	waf_requests_total{result}                 - WAF outcomes (allow/deny/error/shed/circuit_open)
//	waf_request_duration_seconds{result}       - WAF call latency (authz->WAF), histogram
//	waf_inflight_requests                      - in-flight WAF calls (gauge, when WAF enabled)
//	waf_circuit_breaker_state                  - 0 closed / 1 half-open / 2 open (gauge)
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

// Metrics holds the Prometheus collectors and their private registry.
type Metrics struct {
	reg         *prometheus.Registry
	requests    *prometheus.CounterVec
	duration    *prometheus.HistogramVec
	panics      prometheus.Counter
	wafResults  *prometheus.CounterVec
	wafDuration *prometheus.HistogramVec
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
	}

	m.reg.MustRegister(
		m.requests, m.duration, m.panics, m.wafResults, m.wafDuration,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

// RecordDecision records the final verdict returned to Envoy and its latency.
// proto is the traffic protocol ("grpc", "rest", "websocket", "unknown") and
// reason is a low-cardinality category (e.g. "allow_all", "waf_deny").
func (m *Metrics) RecordDecision(allowed bool, proto, reason string, d time.Duration) {
	decision := "deny"
	if allowed {
		decision = "allow"
	}
	m.requests.WithLabelValues(decision, proto, reason).Inc()
	m.duration.WithLabelValues(decision, proto).Observe(d.Seconds())
}

// IncWAFResult counts a WAF outcome (one of the WAF* constants).
func (m *Metrics) IncWAFResult(result string) {
	m.wafResults.WithLabelValues(result).Inc()
}

// ObserveWAFLatency records the latency of a WAF call that actually reached the
// WAF (allow/deny/error) — not shed/circuit_open, which never call out.
func (m *Metrics) ObserveWAFLatency(result string, d time.Duration) {
	m.wafDuration.WithLabelValues(result).Observe(d.Seconds())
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
