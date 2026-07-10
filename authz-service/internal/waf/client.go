// Package waf provides an HTTP client for forwarding authorization requests to
// a Web Application Firewall (WAF) and turning its HTTP status code into an
// allow/deny verdict.
//
// The client forwards the original request (method, path, headers, streamed
// body) to the WAF, preserving the caller's authority as the HTTP/1.1 Host
// header, and reads only the response status — the response body is drained
// (bounded) so the keep-alive connection can be reused. It is allocation-light
// on the hot path and propagates the inbound request context so that a cancelled
// client (e.g. an aborted gRPC stream) cancels the upstream WAF call.
//
// Resilience: an optional bounded semaphore sheds load when too many WAF calls
// are in flight, and an optional circuit breaker short-circuits to the caller's
// fallback decision when the WAF is failing (instead of every request waiting
// out the full timeout).
package waf

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/sony/gobreaker/v2"
	"golang.org/x/sync/semaphore"
)

// maxWAFResponseDrain bounds how much of the WAF response body we read before
// closing. WAF verdicts carry tiny (or empty) bodies; draining a small amount
// lets the connection return to the keep-alive pool, while the cap prevents an
// oversized body from tying up the goroutine or being a DoS vector.
const maxWAFResponseDrain = 4 << 10 // 4 KiB

// Sentinel errors so callers can distinguish *why* the WAF was not consulted and
// log an accurate reason. The verdict (allow/deny) is still the caller's
// fail-open/closed decision in every case.
var (
	// ErrOverloaded is returned when the in-flight concurrency limit is reached.
	ErrOverloaded = errors.New("waf: concurrency limit reached")
	// ErrCircuitOpen is returned when the circuit breaker is open (WAF failing).
	ErrCircuitOpen = errors.New("waf: circuit breaker open")
	// ErrInboundBody wraps a failure to READ the inbound (client→authz) request
	// body while streaming it to the WAF — e.g. the client aborted the upload or
	// exceeded the body-size limit. It is NOT a WAF fault, so the breaker must not
	// count it against WAF health (see IsSuccessful).
	ErrInboundBody = errors.New("waf: inbound request body read failed")
)

// errCapturingReader records the first non-EOF read error while the inbound body
// is streamed to the WAF, so do() can tell an inbound-body failure apart from a
// WAF transport failure (both otherwise surface identically from httpClient.Do).
type errCapturingReader struct {
	r    io.Reader
	errp *error
}

func (e *errCapturingReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		*e.errp = err
	}
	return n, err
}

// hopByHopHeaders are connection-scoped headers that must not be forwarded to
// the WAF (mirrors net/http/httputil's reverse-proxy behavior for parity).
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// BreakerConfig configures the WAF circuit breaker.
type BreakerConfig struct {
	Enabled     bool          // Enable the circuit breaker
	MaxFailures uint32        // Consecutive failures before the breaker opens
	OpenTimeout time.Duration // How long to stay open before probing (half-open)
}

// Config configures the WAF client.
type Config struct {
	URL             string        // WAF base URL (e.g. "https://waf-service:8443")
	Timeout         time.Duration // Per-call timeout
	IdleConnTimeout time.Duration // Idle keep-alive lifetime (0 = 90s default)
	SkipVerify      bool          // Skip TLS verification (development only)
	MaxConcurrency  int64         // Max in-flight WAF calls (0 = unbounded)
	Breaker         BreakerConfig
}

// Client forwards authorization requests to a WAF service.
type Client struct {
	httpClient *http.Client
	baseURL    *url.URL // parsed WAF base URL (nil if URL was invalid)
	logger     *logger.Logger
	sem        *semaphore.Weighted            // nil when MaxConcurrency <= 0
	breaker    *gobreaker.CircuitBreaker[int] // nil when the breaker is disabled
	inflight   atomic.Int64                   // in-flight WAF HTTP calls (for metrics)
}

// NewClient creates a WAF client with a tuned, connection-pooling transport and
// optional concurrency limiting and circuit breaking.
func NewClient(cfg Config, log *logger.Logger) *Client {
	baseURL, err := url.Parse(cfg.URL)
	if err != nil {
		// Keep behavior resilient: report the misconfiguration per call rather
		// than failing service startup.
		log.Error("Invalid WAF URL %q: %v", cfg.URL, err)
		baseURL = nil
	}

	c := &Client{
		httpClient: &http.Client{
			Transport: createTransport(cfg.SkipVerify, cfg.Timeout, cfg.MaxConcurrency, cfg.IdleConnTimeout),
			Timeout:   cfg.Timeout,
		},
		baseURL: baseURL,
		logger:  log,
	}

	if cfg.MaxConcurrency > 0 {
		c.sem = semaphore.NewWeighted(cfg.MaxConcurrency)
		log.Info("WAF concurrency limit: %d", cfg.MaxConcurrency)
	}

	if cfg.Breaker.Enabled {
		c.breaker = newBreaker(cfg.Breaker, log)
		log.Info("WAF circuit breaker enabled (failures=%d, open=%s)",
			cfg.Breaker.MaxFailures, cfg.Breaker.OpenTimeout)
	}

	return c
}

// newBreaker builds the gobreaker instance. Only transport-level failures count
// against the breaker — a WAF 4xx/5xx is a valid deny verdict (Decide returns it
// with a nil error), and a caller cancellation is not the WAF's fault.
func newBreaker(cfg BreakerConfig, log *logger.Logger) *gobreaker.CircuitBreaker[int] {
	maxFailures := cfg.MaxFailures
	if maxFailures == 0 {
		maxFailures = 5
	}
	return gobreaker.NewCircuitBreaker[int](gobreaker.Settings{
		Name:        "waf",
		MaxRequests: 1, // allow a single probe while half-open
		Timeout:     cfg.OpenTimeout,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= maxFailures
		},
		IsSuccessful: func(err error) bool {
			// Only genuine WAF-transport failures count toward the breaker. A
			// cancelled caller (context.Canceled) and an inbound-body read failure
			// (ErrInboundBody — client aborted/oversized upload) are NOT WAF faults.
			return err == nil || errors.Is(err, context.Canceled) || errors.Is(err, ErrInboundBody)
		},
		OnStateChange: func(name string, from, to gobreaker.State) {
			switch to {
			case gobreaker.StateOpen:
				log.Warn("WAF circuit breaker OPEN (WAF failing) — short-circuiting to fallback")
			case gobreaker.StateClosed:
				log.Info("WAF circuit breaker CLOSED (WAF recovered)")
			default:
				log.Info("WAF circuit breaker %s -> %s", from, to)
			}
		},
	})
}

// createTransport builds an HTTP/1.1 transport tuned for high-RPS authz traffic
// to a single WAF host: large idle-connection pool, bounded dial/handshake
// timeouts (so a slow/unreachable WAF cannot pin connections), and TLS session
// resumption to avoid full handshakes on reconnect.
func createTransport(skipVerify bool, timeout time.Duration, maxConcurrency int64, idleConnTimeout time.Duration) *http.Transport {
	dialTimeout := 3 * time.Second
	if timeout > 0 && timeout < dialTimeout {
		dialTimeout = timeout
	}
	if idleConnTimeout <= 0 {
		idleConnTimeout = 30 * time.Second
	}

	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout: dialTimeout,
			// TCP keep-alive probes every 5s keep pooled WAF connections warm
			// against NAT/firewall idle-reaping and detect a silently-dead peer
			// quickly (before it is reused for a non-retryable POST).
			KeepAlive: 5 * time.Second,
		}).DialContext,
		// Large idle pools maximize connection reuse to the single WAF host.
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 256,
		// Defense-in-depth: cap total connections per host to the in-flight
		// concurrency limit so the pool can never exceed what the semaphore
		// admits (they stay coupled). 0 (unbounded concurrency) leaves this 0
		// (unbounded), preserving existing behavior. Since in-flight calls are
		// already bounded by the semaphore and each uses one connection, this
		// never throttles — it only bounds a runaway if the semaphore is removed.
		MaxConnsPerHost:       int(maxConcurrency),
		IdleConnTimeout:       idleConnTimeout,
		TLSHandshakeTimeout:   dialTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
		// Hard-disable HTTP/2: this leg is HTTP/1.1 always. A non-nil empty map
		// guarantees the transport never negotiates h2 via ALPN, regardless of
		// future changes to DialContext/TLSClientConfig/ForceAttemptHTTP2.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: skipVerify, //nolint:gosec // gated by WAF_TLS_SKIP_VERIFY (dev only)
			MinVersion:         tls.VersionTLS12,
			// Resume TLS sessions to skip full handshakes on reconnect.
			ClientSessionCache: tls.NewLRUClientSessionCache(256),
		},
	}
}

// Decide forwards r to the WAF and returns the WAF's HTTP status code. The
// caller maps the status to a verdict via IsAllowed. Concurrency limiting (fast
// shed via ErrOverloaded) and circuit breaking (fast fallback via
// ErrCircuitOpen) are applied when configured.
func (c *Client) Decide(r *http.Request) (int, error) {
	if c.sem != nil {
		// Non-blocking acquire: shed immediately rather than queueing under load.
		if !c.sem.TryAcquire(1) {
			return 0, ErrOverloaded
		}
		defer c.sem.Release(1)
	}

	if c.breaker == nil {
		return c.do(r)
	}

	status, err := c.breaker.Execute(func() (int, error) {
		return c.do(r)
	})
	if errors.Is(err, gobreaker.ErrOpenState) || errors.Is(err, gobreaker.ErrTooManyRequests) {
		return 0, ErrCircuitOpen
	}
	return status, err
}

// Ready reports whether the WAF path is currently healthy: true when there is no
// breaker or the breaker is not open. Used by the readiness probe.
func (c *Client) Ready() bool {
	return c.breaker == nil || c.breaker.State() != gobreaker.StateOpen
}

// Inflight returns the number of WAF HTTP calls currently in flight (gauge).
func (c *Client) Inflight() int64 {
	return c.inflight.Load()
}

// BreakerStateValue returns the breaker state as a gauge value:
// 0 = closed (or no breaker), 1 = half-open, 2 = open.
func (c *Client) BreakerStateValue() float64 {
	if c.breaker == nil {
		return 0
	}
	switch c.breaker.State() {
	case gobreaker.StateHalfOpen:
		return 1
	case gobreaker.StateOpen:
		return 2
	default:
		return 0
	}
}

// do performs the actual WAF HTTP call and returns its status code. Any HTTP
// response (including 4xx/5xx) is a successful interaction (nil error); only
// transport-level failures return an error.
func (c *Client) do(r *http.Request) (int, error) {
	if c.baseURL == nil {
		return 0, fmt.Errorf("waf: client not configured (invalid WAF_URL)")
	}

	// Target = WAF base host + the original request path/query.
	target := *c.baseURL
	target.Path = joinPaths(c.baseURL.Path, r.URL.Path)
	target.RawQuery = r.URL.RawQuery

	// Wrap the inbound body so we can tell a failure to READ it (client aborted /
	// exceeded the size limit) apart from a WAF transport failure — the former
	// must not count against the WAF circuit breaker (see ErrInboundBody).
	var inboundErr error
	var body io.Reader
	if r.Body != nil {
		body = &errCapturingReader{r: r.Body, errp: &inboundErr}
	}

	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), body)
	if err != nil {
		return 0, fmt.Errorf("waf: build request: %w", err)
	}
	out.Header = r.Header.Clone()
	out.ContentLength = r.ContentLength

	// Preserve the caller's authority as the HTTP/1.1 Host (HTTP/2 :authority).
	if authority := clientAuthority(r); authority != "" {
		out.Host = authority
	}
	// Mark internal authz traffic (lets Envoy exclude it from access logs).
	out.Header.Set("x-internal-authz", "true")
	stripPseudoHeaders(out.Header)
	removeHopByHopHeaders(out.Header)

	c.inflight.Add(1)
	defer c.inflight.Add(-1)

	resp, err := c.httpClient.Do(out) //nolint:gosec // G704: destination host is the fixed configured WAF_URL, not attacker-controlled
	if err != nil {
		// A failure to read the inbound body is a client fault, not a WAF fault:
		// tag it so the breaker's IsSuccessful excludes it from WAF health.
		if inboundErr != nil {
			return 0, fmt.Errorf("%w: %v", ErrInboundBody, inboundErr)
		}
		return 0, fmt.Errorf("waf: call failed: %w", err)
	}
	// Read only the status; drain a bounded amount of the body so the keep-alive
	// connection can be reused, then close.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWAFResponseDrain))
	_ = resp.Body.Close()

	return resp.StatusCode, nil
}

// IsAllowed reports whether a WAF status code means "allow".
// 2xx/3xx => allowed; 4xx/5xx => denied.
func IsAllowed(statusCode int) bool {
	return statusCode >= 200 && statusCode < 400
}

// IsTimeout reports whether a Decide error was caused by a timeout — the per-call
// deadline (WAF_TIMEOUT) elapsing or a net-level timeout. A caller cancellation
// (context.Canceled, e.g. an aborted gRPC stream) is deliberately NOT a timeout:
// that is the client giving up, not the WAF being slow.
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var nerr net.Error
	return errors.As(err, &nerr) && nerr.Timeout()
}

// clientAuthority returns the caller's original host/authority. In HTTP/2 this
// is the :authority pseudo-header; in HTTP/1.1 it is the Host header (r.Host).
func clientAuthority(r *http.Request) string {
	if authority := r.Header.Get(":authority"); authority != "" {
		return authority
	}
	return r.Host
}

// stripPseudoHeaders removes HTTP/2 pseudo-headers, which are invalid over
// HTTP/1.1 to the WAF. The :authority -> Host mapping is handled in do.
func stripPseudoHeaders(h http.Header) {
	h.Del(":authority")
	h.Del(":method")
	h.Del(":path")
	h.Del(":scheme")
	h.Del(":status")
}

// removeHopByHopHeaders strips connection-scoped headers (including any listed
// in the Connection header) before forwarding to the WAF.
func removeHopByHopHeaders(h http.Header) {
	for _, f := range h["Connection"] {
		for _, sf := range strings.Split(f, ",") {
			if sf = strings.TrimSpace(sf); sf != "" {
				h.Del(sf)
			}
		}
	}
	for _, hh := range hopByHopHeaders {
		h.Del(hh)
	}
}

// joinPaths joins a base path with the request path using a single slash,
// matching net/http/httputil's single-host reverse-proxy join semantics.
func joinPaths(a, b string) string {
	switch {
	case a == "":
		return b
	case strings.HasSuffix(a, "/") && strings.HasPrefix(b, "/"):
		return a + b[1:]
	case !strings.HasSuffix(a, "/") && !strings.HasPrefix(b, "/"):
		return a + "/" + b
	default:
		return a + b
	}
}
