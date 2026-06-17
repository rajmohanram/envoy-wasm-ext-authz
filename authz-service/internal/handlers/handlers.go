// Package handlers implements HTTP handlers for the authorization service.
// It provides handlers for authorization requests, health checks, metrics,
// and descriptors.
package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/descriptors"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/types"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/utils"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/waf"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// reasonWAFExempt is the decision reason for a request whose path is on the WAF
// inspection exemption list. It is allowed without consulting the WAF.
const reasonWAFExempt = "WAF inspection exempted"

// accessLogMode controls which authorization decisions are written to the
// access log. Denials are logged by default so that high-RPS, mostly-allow
// traffic stays out of container logs.
type accessLogMode int

const (
	accessLogDeny accessLogMode = iota // log denials + exemptions (default)
	accessLogAll                       // log every decision (allow, deny, exempt)
	accessLogOff                       // disable access logging
)

// parseAccessLogMode maps the ACCESS_LOG env value to a mode. Unknown/empty
// values default to deny-only.
func parseAccessLogMode(s string) accessLogMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "all":
		return accessLogAll
	case "off", "none":
		return accessLogOff
	default:
		return accessLogDeny
	}
}

// dynamicConfig is the hot-reloadable slice of the handler's configuration,
// swapped atomically so a config-file change takes effect without a restart and
// without locking the request path. Fields here are exactly the ones the config
// watcher may change at runtime; everything else on AuthzHandler is fixed for
// the process lifetime.
type dynamicConfig struct {
	failOpen  bool                // If true, allow all; if false, forward to WAF
	accessLog accessLogMode       // which decisions are written to the access log
	exempt    map[string]struct{} // paths that skip WAF inspection (exact match)
}

// newDynamicConfig builds the immutable snapshot stored in the atomic pointer.
func newDynamicConfig(failOpen bool, accessLog string, exemptPaths []string) *dynamicConfig {
	exempt := make(map[string]struct{}, len(exemptPaths))
	for _, p := range exemptPaths {
		exempt[p] = struct{}{}
	}
	return &dynamicConfig{
		failOpen:  failOpen,
		accessLog: parseAccessLogMode(accessLog),
		exempt:    exempt,
	}
}

// AuthzHandler handles authorization requests (reverse proxy mode)
// Supports two modes based on fail_open configuration:
// - fail_open=true: Allow all requests immediately
// - fail_open=false: Forward to WAF for authorization (unless the path is exempt)
type AuthzHandler struct {
	logger     *logger.Logger
	metrics    *metrics.Metrics
	wafClient  *waf.Client
	wafEnabled bool
	dyn        atomic.Pointer[dynamicConfig] // hot-reloadable subset (see SetDynamic)
}

// NewAuthzHandler creates a new authorization handler.
// accessLog selects which decisions are logged ("deny" [default], "all", "off").
// exemptPaths lists request paths that skip WAF inspection.
func NewAuthzHandler(log *logger.Logger, m *metrics.Metrics, failOpen bool, wafClient *waf.Client, wafEnabled bool, accessLog string, exemptPaths []string) *AuthzHandler {
	h := &AuthzHandler{
		logger:     log,
		metrics:    m,
		wafClient:  wafClient,
		wafEnabled: wafEnabled,
	}
	h.dyn.Store(newDynamicConfig(failOpen, accessLog, exemptPaths))
	return h
}

// SetDynamic atomically swaps the hot-reloadable configuration (fail-open
// posture, access-log mode, WAF exemption list). Called by the config watcher;
// safe to call concurrently with in-flight requests.
func (h *AuthzHandler) SetDynamic(failOpen bool, accessLog string, exemptPaths []string) {
	h.dyn.Store(newDynamicConfig(failOpen, accessLog, exemptPaths))
}

// ServeHTTP implements http.Handler interface for authorization requests.
// It processes requests in three steps:
// 1. Logs the incoming request with source IP information
// 2. Makes authorization decision based on configuration (fail-open mode or WAF check)
// 3. Records metrics and returns JSON response
//
// Authorization modes:
//   - fail_open=true: Immediately allows all requests (development/testing)
//   - fail_open=false + WAF enabled: Forwards to WAF for decision
//   - fail_open=false + WAF disabled: Denies all requests by default
func (h *AuthzHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	// Load the hot-reloadable config once per request so the decision and its
	// access log see a consistent snapshot even if a reload lands mid-request.
	d := h.dyn.Load()

	// Make authorization decision, respond, record metrics.
	allowed, reason := h.authorize(d, r)
	h.sendAuthzResponse(w, allowed, reason)
	dur := time.Since(start)
	h.metrics.RecordDecision(allowed, protoLabel(r), metricReason(allowed, reason), dur)

	// Access logging (denials + exemptions by default; see logDecision).
	h.logDecision(d, r, allowed, reason, dur)
}

// metricReason maps a decision reason string to a low-cardinality metric label.
func metricReason(allowed bool, reason string) string {
	switch {
	case strings.HasPrefix(reason, "Allow-all"):
		return "allow_all"
	case strings.HasPrefix(reason, reasonWAFExempt):
		return "waf_exempt"
	case strings.HasPrefix(reason, "WAF not enabled"):
		return "waf_disabled"
	case strings.Contains(reason, "circuit open"):
		return "waf_circuit_open"
	case strings.HasPrefix(reason, "WAF overloaded"):
		return "waf_overloaded"
	case strings.HasPrefix(reason, "WAF unavailable"):
		return "waf_unavailable"
	case strings.HasPrefix(reason, "WAF decision"):
		if allowed {
			return "waf_allow"
		}
		return "waf_deny"
	default:
		if allowed {
			return "allow"
		}
		return "deny"
	}
}

// protoLabel derives the coarse traffic class for metrics from the headers the
// WASM filter stamps on the reconstructed HTTP/1.1 subrequest. Deliberately
// coarse — grpc is a single class here (no streaming sub-types; that breakdown
// lives in the filter's own metrics):
//   - grpc      → "x-grpc-type" is present
//   - websocket → "x-authz-traffic-type: websocket"
//   - json      → non-gRPC with a JSON content-type
//   - other     → any other non-gRPC body (HTML, text, form, binary, …)
//
// Header lookups are case-insensitive (net/http canonicalizes names).
func protoLabel(r *http.Request) string {
	if r.Header.Get("X-Grpc-Type") != "" {
		return "grpc"
	}
	if r.Header.Get("X-Authz-Traffic-Type") == "websocket" {
		return "websocket"
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
		return "json"
	}
	return "other"
}

// logDecision emits a single access-log line per request. To keep high-RPS,
// mostly-allow traffic out of container logs, only DENY decisions are logged by
// default (ACCESS_LOG=deny). ACCESS_LOG=all also logs allows; ACCESS_LOG=off
// disables access logging. Errors and warnings elsewhere are unaffected.
//
// The allocating source string is only built on a path that actually logs, so
// the default allow path performs no logging work here.
func (h *AuthzHandler) logDecision(d *dynamicConfig, r *http.Request, allowed bool, reason string, dur time.Duration) {
	if d.accessLog == accessLogOff {
		return
	}
	// Exemptions bypass WAF inspection, so they are ALWAYS logged (a
	// security-relevant event) regardless of the deny/all mode. Otherwise only
	// denials are logged unless ACCESS_LOG=all.
	exempt := reason == reasonWAFExempt
	if !exempt && allowed && d.accessLog != accessLogAll {
		return
	}

	// In json mode emit queryable fields; in console mode keep the human line.
	if h.logger.IsStructured() {
		h.logAccessJSON(r, allowed, exempt, reason, dur)
	} else {
		h.logAccessText(r, allowed, exempt, reason, dur)
	}

	if h.logger.IsDebugEnabled() {
		h.logHeaders(r)
	}
}

// logAccessText emits the human-readable single-line access log (console mode).
func (h *AuthzHandler) logAccessText(r *http.Request, allowed, exempt bool, reason string, dur time.Duration) {
	switch {
	case exempt:
		h.logger.Warn("AUTHZ EXEMPT: %s %s from %s in %v (%s)", r.Method, r.URL.Path, clientSource(r), dur, reason)
	case allowed:
		h.logger.Info("AUTHZ ALLOW: %s %s from %s in %v", r.Method, r.URL.Path, clientSource(r), dur)
	default:
		h.logger.Warn("AUTHZ DENY: %s %s from %s in %v (%s)", r.Method, r.URL.Path, clientSource(r), dur, reason)
	}
}

// logAccessJSON emits a field-level access log (json mode). Denials log at warn
// so they stand out; allows (ACCESS_LOG=all) log at info. The "event" field is a
// stable key for filtering all access logs; "reason" pairs with the
// authz_requests_total metric's reason label for log/metric correlation.
func (h *AuthzHandler) logAccessJSON(r *http.Request, allowed, exempt bool, reason string, dur time.Duration) {
	level := logger.InfoLevel
	decision := "allow"
	switch {
	case exempt:
		level = logger.WarnLevel
		decision = "exempt"
	case !allowed:
		level = logger.WarnLevel
		decision = "deny"
	}

	e := h.logger.Entry(level).
		Str("event", "authz_decision").
		Str("decision", decision).
		Str("method", r.Method).
		Str("path", r.URL.Path).
		Str("peer", r.RemoteAddr).
		Str("reason", reason).
		Dur("duration_ms", dur)
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		e = e.Str("xff", xff)
	}
	e.Msg("authz " + decision)
}

// clientSource returns the caller address with the X-Forwarded-For chain (if
// present). Only called for logged requests (denials by default).
func clientSource(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return r.RemoteAddr + " (XFF: " + xff + ")"
	}
	return r.RemoteAddr
}

// authorize makes the authorization decision based on configuration
func (h *AuthzHandler) authorize(d *dynamicConfig, r *http.Request) (allowed bool, reason string) {
	if d.failOpen {
		return true, "Allow-all mode (fail_open=true)"
	}

	if !h.wafEnabled {
		// Per-request detail stays at Debug to avoid flooding; the deny is
		// captured by the access log (reason) and the authz_requests_total metric.
		h.logger.Debug("WAF not enabled but fail_open=false - denying request by default")
		return false, "WAF not enabled (fail_open=false)"
	}

	// WAF inspection exemption: configured paths skip the WAF and are allowed
	// directly. Used to keep flagged-but-trusted methods flowing when the WAF
	// produces false positives. Logged as a distinct "exempt" decision.
	if h.isExempt(d, r) {
		return true, reasonWAFExempt
	}

	return h.callWAF(d.failOpen, r)
}

// isExempt reports whether the request targets a path on the WAF-inspection
// exemption list. Both the request path (the value shown as "path" in the access
// log) and the canonical gRPC method (the X-Grpc-Path header the WASM filter
// stamps, e.g. /pkg.Service/Method) are checked against the same set, so an
// operator can list either form — important because an HTTP-annotated gRPC
// method's :path is rewritten while X-Grpc-Path stays canonical.
func (h *AuthzHandler) isExempt(d *dynamicConfig, r *http.Request) bool {
	if len(d.exempt) == 0 {
		return false
	}
	if _, ok := d.exempt[r.URL.Path]; ok {
		return true
	}
	if gp := r.Header.Get("X-Grpc-Path"); gp != "" {
		if _, ok := d.exempt[gp]; ok {
			return true
		}
	}
	return false
}

// logHeaders logs request headers with sensitive values masked
func (h *AuthzHandler) logHeaders(r *http.Request) {
	h.logger.Debug("Request Headers:")

	// Log HTTP/2 pseudo-header equivalents (Go converts these from HTTP/2 frame)
	h.logger.Debug("  :authority: %s", r.Host)
	h.logger.Debug("  :method: %s", r.Method)
	h.logger.Debug("  :path: %s", r.URL.Path)
	if r.URL.Scheme != "" {
		h.logger.Debug("  :scheme: %s", r.URL.Scheme)
	}
	h.logger.Debug("  ---")

	// Log regular headers
	for name, values := range r.Header {
		// Mask sensitive headers
		nameLower := strings.ToLower(name)
		if utils.IsSensitiveHeader(nameLower) {
			h.logger.Debug("  %s: [MASKED]", name)
		} else {
			for _, value := range values {
				h.logger.Debug("  %s: %s", name, value)
			}
		}
	}
}

// responseCache holds pre-marshaled JSON for the fixed-text decisions on the
// hot path, so the common allow/deny responses are served with a single Write
// and no per-request JSON encoding. Bytes are byte-for-byte identical to
// json.NewEncoder(w).Encode(...) (compact JSON + trailing newline).
var responseCache = buildResponseCache()

// commonWAFStatuses are the WAF HTTP status codes pre-built on the hot path —
// both the pre-marshaled response cache and the decision-reason intern table.
var commonWAFStatuses = []int{200, 204, 301, 302, 400, 401, 403, 404, 429, 500, 502, 503}

// wafDecisionReasons pre-formats "WAF decision: N" for the common status codes so
// the hot path reuses an interned string instead of fmt.Sprintf-allocating one
// per WAF call (A2). Uncommon codes fall back to fmt.Sprintf.
var wafDecisionReasons = func() map[int]string {
	m := make(map[int]string, len(commonWAFStatuses))
	for _, code := range commonWAFStatuses {
		m[code] = fmt.Sprintf("WAF decision: %d", code)
	}
	return m
}()

// wafDecisionReason returns the interned "WAF decision: N" reason for common WAF
// statuses, allocating only for uncommon ones.
func wafDecisionReason(status int) string {
	if s, ok := wafDecisionReasons[status]; ok {
		return s
	}
	return fmt.Sprintf("WAF decision: %d", status)
}

func buildResponseCache() map[string][]byte {
	responses := []types.AuthzResponse{
		{Allowed: true, Reason: "Allow-all mode (fail_open=true)"},
		{Allowed: true, Reason: reasonWAFExempt},
		{Allowed: false, Reason: "WAF not enabled (fail_open=false)"},
		{Allowed: true, Reason: "WAF unavailable (fail-open)"},
		{Allowed: false, Reason: "WAF unavailable (fail-closed)"},
		{Allowed: true, Reason: "WAF overloaded (fail-open)"},
		{Allowed: false, Reason: "WAF overloaded (fail-closed)"},
		{Allowed: true, Reason: "WAF unavailable (circuit open, fail-open)"},
		{Allowed: false, Reason: "WAF unavailable (circuit open, fail-closed)"},
	}
	// Pre-cache common WAF status decisions (e.g. "WAF decision: 200"), which
	// are the hot responses when a WAF is enabled.
	for _, code := range commonWAFStatuses {
		responses = append(responses, types.AuthzResponse{
			Allowed: waf.IsAllowed(code),
			Reason:  fmt.Sprintf("WAF decision: %d", code),
		})
	}

	cache := make(map[string][]byte, len(responses))
	for _, resp := range responses {
		b, err := json.Marshal(resp)
		if err != nil {
			continue
		}
		cache[resp.Reason] = append(b, '\n') // match json.Encoder's trailing newline
	}
	return cache
}

// sendAuthzResponse writes the authorization decision as JSON (HTTP 200).
// Fixed-text decisions are served from responseCache; any dynamic reason falls
// back to streaming JSON encoding.
func (h *AuthzHandler) sendAuthzResponse(w http.ResponseWriter, allowed bool, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if cached, ok := responseCache[reason]; ok {
		if _, err := w.Write(cached); err != nil {
			h.logger.Error("Failed to write response: %v", err)
		}
		return
	}

	if err := json.NewEncoder(w).Encode(types.AuthzResponse{Allowed: allowed, Reason: reason}); err != nil {
		h.logger.Error("Failed to encode response: %v", err)
	}
}

// callWAF forwards the request to the WAF and derives the decision from the
// WAF's HTTP status code. The body is streamed (not buffered) and the inbound
// request context is propagated so a cancelled caller cancels the WAF call.
func (h *AuthzHandler) callWAF(failOpen bool, r *http.Request) (bool, string) {
	// Add this service's client IP to the X-Forwarded-For chain so the WAF
	// sees the full proxy path.
	h.appendClientIPToXFF(r)

	if h.logger.IsDebugEnabled() {
		h.logger.Debug("Forwarding request to WAF: %s %s", r.Method, r.URL.Path)
	}

	start := time.Now()
	status, err := h.wafClient.Decide(r)
	elapsed := time.Since(start)
	if err != nil {
		// Record the resilience outcome. shed/circuit_open never reached the WAF,
		// so only "error" contributes to the WAF latency histogram.
		switch {
		case errors.Is(err, waf.ErrOverloaded):
			h.metrics.IncWAFResult(metrics.WAFShed)
		case errors.Is(err, waf.ErrCircuitOpen):
			h.metrics.IncWAFResult(metrics.WAFCircuitOpen)
		default:
			h.metrics.IncWAFResult(metrics.WAFError)
			h.metrics.ObserveWAFLatency(metrics.WAFError, elapsed)
			// A timeout is the dominant kind of WAF error worth alerting on
			// separately; count it as a drill-down of the generic error result.
			if waf.IsTimeout(err) {
				h.metrics.IncWAFTimeout()
			}
		}
		// The verdict follows the fail-open/closed posture; only the reason text
		// distinguishes why the WAF was not consulted. Logged at Debug to avoid
		// flooding under a WAF outage (breaker state changes are logged once).
		if h.logger.IsDebugEnabled() {
			h.logger.Debug("WAF call did not complete: %v", err)
		}
		return failOpen, wafFallbackReason(failOpen, err)
	}

	allowed := waf.IsAllowed(status)
	result := metrics.WAFDeny
	if allowed {
		result = metrics.WAFAllow
	}
	h.metrics.IncWAFResult(result)
	h.metrics.ObserveWAFLatency(result, elapsed)

	if h.logger.IsDebugEnabled() {
		h.logger.Debug("WAF decision: status=%d allowed=%t", status, allowed)
	}
	return allowed, wafDecisionReason(status)
}

// wafFallbackReason builds the decision reason when the WAF could not return a
// verdict, distinguishing overload and circuit-open from a generic failure.
func wafFallbackReason(failOpen bool, err error) string {
	posture := "fail-closed"
	if failOpen {
		posture = "fail-open"
	}
	switch {
	case errors.Is(err, waf.ErrOverloaded):
		return "WAF overloaded (" + posture + ")"
	case errors.Is(err, waf.ErrCircuitOpen):
		return "WAF unavailable (circuit open, " + posture + ")"
	default:
		return "WAF unavailable (" + posture + ")"
	}
}

// appendClientIPToXFF adds the client IP from RemoteAddr to X-Forwarded-For header
// This maintains the proxy chain: client -> envoy -> authz -> waf
func (h *AuthzHandler) appendClientIPToXFF(r *http.Request) {
	// Extract host from RemoteAddr ("ip:port"). net.SplitHostPort handles IPv6
	// (e.g. "[::1]:443") correctly, unlike a naive LastIndex(":").
	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	}

	// Append to X-Forwarded-For chain
	if prior := r.Header.Get("X-Forwarded-For"); prior != "" {
		r.Header.Set("X-Forwarded-For", prior+", "+clientIP)
	} else {
		r.Header.Set("X-Forwarded-For", clientIP)
	}

	if h.logger.IsDebugEnabled() {
		h.logger.Debug("Updated X-Forwarded-For: %s", r.Header.Get("X-Forwarded-For"))
	}
}

// sendJSONResponse is a shared utility for sending JSON responses
func sendJSONResponse(w http.ResponseWriter, logger *logger.Logger, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)

	if err := json.NewEncoder(w).Encode(data); err != nil {
		logger.Error("Failed to encode response: %v", err)
	}
}

// HealthHandler handles health check requests
type HealthHandler struct {
	logger  *logger.Logger
	version string
}

// NewHealthHandler creates a new health check handler. version is the build
// version reported in the response (useful for confirming what is deployed).
func NewHealthHandler(log *logger.Logger, version string) *HealthHandler {
	return &HealthHandler{
		logger:  log,
		version: version,
	}
}

// ServeHTTP implements http.Handler
func (h *HealthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sendJSONResponse(w, h.logger, http.StatusOK, map[string]any{
		"status":    "healthy",
		"timestamp": time.Now().Unix(),
		"service":   "grpc-authz-service",
		"version":   h.version,
	})
}

// DescriptorHandler serves proto descriptors
type DescriptorHandler struct {
	store  *descriptors.Store
	logger *logger.Logger
}

// NewDescriptorHandler creates a new descriptor handler
func NewDescriptorHandler(store *descriptors.Store, log *logger.Logger) *DescriptorHandler {
	return &DescriptorHandler{
		store:  store,
		logger: log,
	}
}

// ServeHTTP implements http.Handler
// Supports:
//
//	GET /descriptors           - List all descriptors
//	GET /descriptors/{name}    - Get specific descriptor (binary)
//	GET /descriptors/{name}?format=base64 - Get descriptor as base64
//	GET /descriptors/{name}?format=json   - Parsed view: services, methods, validation
//
// The json format takes additional query parameters for drill-down:
//
//	service=<full name>  - Only this service (e.g. logstream.LogService)
//	method=<name>        - Only this method (requires service=)
//	include=messages     - Add field schemas of the methods' input/output
//	                       messages, plus all message/enum types reachable
//	                       from their fields
func (h *DescriptorHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse path
	path := strings.TrimPrefix(r.URL.Path, "/descriptors")
	path = strings.TrimPrefix(path, "/")

	// List all descriptors
	if path == "" {
		h.listDescriptors(w)
		return
	}

	// Get specific descriptor
	h.getDescriptor(w, r, path)
}

// listDescriptors returns all available descriptors
func (h *DescriptorHandler) listDescriptors(w http.ResponseWriter) {
	names := h.store.List()

	response := map[string]any{
		"descriptors": names,
		"count":       len(names),
	}

	sendJSONResponse(w, h.logger, http.StatusOK, response)
	h.logger.Debug("Served descriptor list (%d descriptors)", len(names))
}

// getDescriptor returns a specific descriptor
func (h *DescriptorHandler) getDescriptor(w http.ResponseWriter, r *http.Request, name string) {
	format := r.URL.Query().Get("format")

	if format == "json" {
		h.sendDescriptorInfo(w, r, name)
		return
	}

	data, err := h.store.Get(name)
	if err != nil {
		h.logger.Warn("Descriptor not found: %s", name)
		http.Error(w, "Descriptor not found", http.StatusNotFound)
		return
	}

	if format == "base64" {
		h.sendDescriptorAsBase64(w, name, data)
	} else {
		h.sendDescriptorAsBinary(w, name, data)
	}
}

// descriptorInfoResponse is the ?format=json payload: the (possibly filtered)
// parsed descriptor view, optionally extended with message/enum schemas.
type descriptorInfoResponse struct {
	*descriptors.Info
	Messages map[string]descriptors.MessageInfo `json:"messages,omitempty"`
	Enums    map[string]descriptors.EnumInfo    `json:"enums,omitempty"`
}

// sendDescriptorInfo serves the parsed JSON view of a descriptor, honoring the
// service=/method=/include=messages query parameters.
func (h *DescriptorHandler) sendDescriptorInfo(w http.ResponseWriter, r *http.Request, name string) {
	info, err := h.store.Info(name)
	if err != nil {
		h.logger.Warn("Descriptor not found: %s", name)
		http.Error(w, "Descriptor not found", http.StatusNotFound)
		return
	}

	query := r.URL.Query()
	service := query.Get("service")
	method := query.Get("method")
	if method != "" && service == "" {
		http.Error(w, "Query parameter 'method' requires 'service'", http.StatusBadRequest)
		return
	}

	view, err := info.Filter(service, method)
	if err != nil {
		// Filter only fails on an unknown service/method name.
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	response := descriptorInfoResponse{Info: view}

	if hasIncludeValue(query.Get("include"), "messages") {
		roots := make([]string, 0, len(view.Services)*2)
		for _, svc := range view.Services {
			for _, m := range svc.Methods {
				roots = append(roots, m.Input, m.Output)
			}
		}
		messages, enums, err := info.MessageSchemas(roots)
		if err != nil {
			// The descriptor was fully resolved at load time, so this is unreachable
			// in practice; surface it rather than serving a silently partial view.
			h.logger.Error("Failed to resolve message schemas for '%s': %v", name, err)
			http.Error(w, "Failed to resolve message schemas", http.StatusInternalServerError)
			return
		}
		response.Messages = messages
		if len(enums) > 0 {
			response.Enums = enums
		}
	}

	sendJSONResponse(w, h.logger, http.StatusOK, response)
	h.logger.Debug("Served descriptor '%s' as json (service=%q method=%q)", name, service, method)
}

// hasIncludeValue reports whether a comma-separated include= parameter
// contains the given value.
func hasIncludeValue(include, value string) bool {
	for _, part := range strings.Split(include, ",") {
		if strings.TrimSpace(part) == value {
			return true
		}
	}
	return false
}

// sendDescriptorAsBase64 sends descriptor as base64-encoded JSON
func (h *DescriptorHandler) sendDescriptorAsBase64(w http.ResponseWriter, name string, data []byte) {
	response := map[string]any{
		"name":       name,
		"data":       base64.StdEncoding.EncodeToString(data),
		"size_bytes": len(data),
	}

	sendJSONResponse(w, h.logger, http.StatusOK, response)
	h.logger.Debug("Served descriptor '%s' as base64 (%d bytes)", name, len(data))
}

// sendDescriptorAsBinary sends descriptor as binary data
func (h *DescriptorHandler) sendDescriptorAsBinary(w http.ResponseWriter, name string, data []byte) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", name))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	w.WriteHeader(http.StatusOK)

	if _, err := w.Write(data); err != nil {
		h.logger.Error("Failed to write descriptor: %v", err)
	}

	h.logger.Debug("Served descriptor '%s' as binary (%d bytes)", name, len(data))
}
