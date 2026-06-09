// Package config provides configuration management for the authorization service.
// Configuration is loaded from environment variables with sensible production defaults.
//
// Environment Variables:
//   - PORT: Main authorization server port - default: "443"
//   - WAF_PROXY_ENABLED: start the inline-WAF re-injection terminus on WAF_PROXY_PORT - default: false
//   - WAF_PROXY_PORT: WAF proxy server port (only used when WAF_PROXY_ENABLED) - default: "8443"
//   - LOG_LEVEL: Logging level (debug, info, warn, error) - default: "info"
//   - READ_TIMEOUT: HTTP read timeout in seconds - default: 10
//   - WRITE_TIMEOUT: HTTP write timeout in seconds - default: 10
//   - SHUTDOWN_TIMEOUT: Graceful shutdown timeout in seconds - default: 15
//   - ENABLE_METRICS: Enable /metrics endpoint - default: false
//   - FAIL_OPEN: Allow all requests when true, forward to WAF when false - default: true
//   - WAF_ENABLED: Enable WAF integration - default: false
//   - WAF_URL: WAF service URL - default: "https://waf-service:8443"
//   - WAF_TIMEOUT: WAF request timeout in seconds - default: 5
//   - WAF_TLS_SKIP_VERIFY: Skip TLS verification (insecure, use only in dev) - default: false
//   - ACCESS_LOG: Which decisions to log: "deny" (default), "all", or "off"
//   - MAX_HEADER_BYTES: Max request header size in bytes - default: 1048576 (1 MiB)
//   - MAX_REQUEST_BODY_BYTES: Max request body size in bytes (0 = unlimited) - default: 4194304 (4 MiB)
//   - WAF_MAX_CONCURRENCY: Max in-flight WAF calls (0 = unbounded) - default: 0
//   - WAF_BREAKER_ENABLED: Enable the WAF circuit breaker - default: true
//   - WAF_BREAKER_FAILURES: Consecutive failures before the breaker opens - default: 5
//   - WAF_BREAKER_OPEN_SECS: Seconds the breaker stays open before probing - default: 5
package config

import (
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/utils"
	"strings"
)

// Config holds all service configuration settings.
// All fields are loaded from environment variables with sensible defaults.
type Config struct {
	Port            string // Main authorization server port (default: "443")
	LogLevel        string // Logging level: debug, info, warn, error
	ReadTimeout     int    // HTTP server read timeout in seconds
	WriteTimeout    int    // HTTP server write timeout in seconds
	ShutdownTimeout int    // Graceful shutdown timeout in seconds
	EnableMetrics   bool   // Enable /metrics endpoint for performance monitoring
	FailOpen        bool   // Authorization mode: true=allow all, false=check with WAF
	AccessLog       string // Which decisions to log: "deny" (default), "all", "off"
	// Inbound request limits (DoS hardening)
	MaxHeaderBytes      int   // Max request header size in bytes
	MaxRequestBodyBytes int64 // Max request body size in bytes (0 = unlimited)
	// WAF Integration Settings
	WAFEnabled       bool   // Enable Web Application Firewall integration
	WAFURL           string // WAF service base URL
	WAFProxyEnabled  bool   // Start the WAF-proxy server on WAFProxyPort (default: false)
	WAFProxyPort     string // Port for WAF-inspected traffic (default: "8443")
	WAFTimeout       int    // WAF request timeout in seconds
	WAFTLSSkipVerify bool   // Skip TLS certificate verification (insecure, dev only)
	// WAF Resilience Settings
	WAFMaxConcurrency  int64 // Max in-flight WAF calls (0 = unbounded)
	WAFBreakerEnabled  bool  // Enable the WAF circuit breaker
	WAFBreakerFailures int   // Consecutive failures before the breaker opens
	WAFBreakerOpenSecs int   // Seconds the breaker stays open before probing
}

// Load reads configuration from environment variables and returns a Config instance
// with production-safe defaults.
//
// This function never fails - invalid or missing environment variables fall back to
// sensible defaults to ensure the service can always start.
func Load() *Config {
	return &Config{
		Port:            utils.GetString("PORT", "443"), // Main authorization port
		LogLevel:        strings.ToLower(utils.GetString("LOG_LEVEL", "info")),
		ReadTimeout:     utils.GetInt("READ_TIMEOUT", 10),     // 10 seconds
		WriteTimeout:    utils.GetInt("WRITE_TIMEOUT", 10),    // 10 seconds
		ShutdownTimeout: utils.GetInt("SHUTDOWN_TIMEOUT", 15), // 15 seconds
		EnableMetrics:   utils.GetBool("ENABLE_METRICS", false),
		FailOpen:        utils.GetBool("FAIL_OPEN", true),      // Default: true (allow-all mode)
		AccessLog:       utils.GetString("ACCESS_LOG", "deny"), // Default: log denials only
		// Inbound request limits (DoS hardening). Body default (4MiB) is far above
		// the WASM plugin's 256KiB authz-request cap, so real traffic is unaffected.
		MaxHeaderBytes:      utils.GetInt("MAX_HEADER_BYTES", 1<<20),              // 1 MiB
		MaxRequestBodyBytes: int64(utils.GetInt("MAX_REQUEST_BODY_BYTES", 4<<20)), // 4 MiB
		// WAF Integration
		WAFEnabled: utils.GetBool("WAF_ENABLED", false), // Default: false (disabled)
		WAFURL:     utils.GetString("WAF_URL", "https://waf-service:8443"),
		// Off by default: only needed for the inline-WAF model where the WAF
		// re-injects approved traffic and this terminus returns 200. When Envoy
		// answers X-WAF-Inspection traffic itself (direct_response), leave disabled.
		WAFProxyEnabled:  utils.GetBool("WAF_PROXY_ENABLED", false),
		WAFProxyPort:     utils.GetString("WAF_PROXY_PORT", "8443"), // WAF proxy port
		WAFTimeout:       utils.GetInt("WAF_TIMEOUT", 5),
		WAFTLSSkipVerify: utils.GetBool("WAF_TLS_SKIP_VERIFY", false), // Default: false (secure by default)
		// WAF Resilience
		WAFMaxConcurrency:  int64(utils.GetInt("WAF_MAX_CONCURRENCY", 0)), // Default: 0 (unbounded)
		WAFBreakerEnabled:  utils.GetBool("WAF_BREAKER_ENABLED", true),    // Default: enabled
		WAFBreakerFailures: utils.GetInt("WAF_BREAKER_FAILURES", 5),
		WAFBreakerOpenSecs: utils.GetInt("WAF_BREAKER_OPEN_SECS", 5),
	}
}
