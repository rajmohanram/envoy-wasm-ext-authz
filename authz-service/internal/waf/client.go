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
package waf

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
)

// maxWAFResponseDrain bounds how much of the WAF response body we read before
// closing. WAF verdicts carry tiny (or empty) bodies; draining a small amount
// lets the connection return to the keep-alive pool, while the cap prevents an
// oversized body from tying up the goroutine or being a DoS vector.
const maxWAFResponseDrain = 4 << 10 // 4 KiB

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

// Client forwards authorization requests to a WAF service.
type Client struct {
	httpClient *http.Client
	baseURL    *url.URL // parsed WAF base URL (nil if WAF_URL was invalid)
	logger     *logger.Logger
}

// NewClient creates a WAF client with a tuned, connection-pooling transport.
//
//   - wafURL:     base URL of the WAF service (e.g. "https://waf-service:8443")
//   - timeout:    overall per-call timeout
//   - skipVerify: skip TLS verification (development only)
//   - log:        logger for operational messages
func NewClient(wafURL string, timeout time.Duration, skipVerify bool, log *logger.Logger) *Client {
	baseURL, err := url.Parse(wafURL)
	if err != nil {
		// Keep behavior resilient: return a client whose Decide() reports the
		// misconfiguration per call rather than failing service startup.
		log.Error("Invalid WAF URL %q: %v", wafURL, err)
		baseURL = nil
	}

	return &Client{
		httpClient: &http.Client{
			Transport: createTransport(skipVerify, timeout),
			Timeout:   timeout,
		},
		baseURL: baseURL,
		logger:  log,
	}
}

// createTransport builds an HTTP/1.1 transport tuned for high-RPS authz traffic
// to a single WAF host: large idle-connection pool, bounded dial/handshake
// timeouts (so a slow/unreachable WAF cannot pin connections), and TLS session
// resumption to avoid full handshakes on reconnect.
func createTransport(skipVerify bool, timeout time.Duration) *http.Transport {
	dialTimeout := 3 * time.Second
	if timeout > 0 && timeout < dialTimeout {
		dialTimeout = timeout
	}

	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		// Large idle pools maximize connection reuse to the single WAF host.
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: skipVerify, //nolint:gosec // gated by WAF_TLS_SKIP_VERIFY (dev only)
			MinVersion:         tls.VersionTLS12,
			// Resume TLS sessions to skip full handshakes on reconnect.
			ClientSessionCache: tls.NewLRUClientSessionCache(256),
		},
	}
}

// Decide forwards r to the WAF and returns the WAF's HTTP status code. The
// caller maps the status to a verdict via IsAllowed. The request body is
// streamed (not buffered), the inbound context is propagated, and only the
// status is read — the body is drained (bounded) and closed for reuse.
func (c *Client) Decide(r *http.Request) (int, error) {
	if c.baseURL == nil {
		return 0, fmt.Errorf("waf: client not configured (invalid WAF_URL)")
	}

	// Target = WAF base host + the original request path/query.
	target := *c.baseURL
	target.Path = joinPaths(c.baseURL.Path, r.URL.Path)
	target.RawQuery = r.URL.RawQuery

	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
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

	resp, err := c.httpClient.Do(out)
	if err != nil {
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

// clientAuthority returns the caller's original host/authority. In HTTP/2 this
// is the :authority pseudo-header; in HTTP/1.1 it is the Host header (r.Host).
func clientAuthority(r *http.Request) string {
	if authority := r.Header.Get(":authority"); authority != "" {
		return authority
	}
	return r.Host
}

// stripPseudoHeaders removes HTTP/2 pseudo-headers, which are invalid over
// HTTP/1.1 to the WAF. The :authority -> Host mapping is handled in Decide.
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
