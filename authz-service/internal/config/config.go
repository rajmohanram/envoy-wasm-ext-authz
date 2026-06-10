// Package config provides configuration management for the authorization service.
// Configuration is loaded from environment variables with sensible production defaults.
//
// Environment Variables:
//   - PORT: Main authorization server port - default: "8443" with TLS, "8080" without
//   - TLS_CERT_FILE: TLS certificate path; TLS is enabled only when both cert and key are set
//   - TLS_KEY_FILE: TLS private key path
//   - LOG_LEVEL: Logging level (debug, info, warn, error) - default: "info"
//   - READ_TIMEOUT: HTTP read timeout in seconds - default: 10
//   - WRITE_TIMEOUT: HTTP write timeout in seconds - default: 10
//   - SHUTDOWN_TIMEOUT: Graceful shutdown timeout in seconds - default: 15
//   - ENABLE_METRICS: Enable the /metrics endpoint on its own plain-HTTP listener - default: true
//   - METRICS_PORT: Dedicated plain-HTTP Prometheus metrics port (only used when ENABLE_METRICS) - default: "9090"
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
	Port            string // Main authorization server port (default: "8443" with TLS, "8080" without)
	TLSCertFile     string // TLS certificate path; empty disables TLS
	TLSKeyFile      string // TLS private key path; empty disables TLS
	LogLevel        string // Logging level: debug, info, warn, error
	ReadTimeout     int    // HTTP server read timeout in seconds
	WriteTimeout    int    // HTTP server write timeout in seconds
	ShutdownTimeout int    // Graceful shutdown timeout in seconds
	EnableMetrics   bool   // Enable the /metrics endpoint for performance monitoring
	MetricsPort     string // Dedicated plain-HTTP Prometheus metrics port (default: "9090")
	FailOpen        bool   // Authorization mode: true=allow all, false=check with WAF
	AccessLog       string // Which decisions to log: "deny" (default), "all", "off"
	// Inbound request limits (DoS hardening)
	MaxHeaderBytes      int   // Max request header size in bytes
	MaxRequestBodyBytes int64 // Max request body size in bytes (0 = unlimited)
	// WAF Integration Settings
	WAFEnabled       bool   // Enable Web Application Firewall integration
	WAFURL           string // WAF service base URL
	WAFTimeout       int    // WAF request timeout in seconds
	WAFTLSSkipVerify bool   // Skip TLS certificate verification (insecure, dev only)
	// WAF Resilience Settings
	WAFMaxConcurrency  int64  // Max in-flight WAF calls (0 = unbounded)
	WAFBreakerEnabled  bool   // Enable the WAF circuit breaker
	WAFBreakerFailures uint32 // Consecutive failures before the breaker opens
	WAFBreakerOpenSecs int    // Seconds the breaker stays open before probing
}

// Load reads configuration from environment variables and returns a Config instance
// with production-safe defaults.
//
// This function never fails - invalid or missing environment variables fall back to
// sensible defaults to ensure the service can always start.
func Load() *Config {
	certFile := utils.GetString("TLS_CERT_FILE", "")
	keyFile := utils.GetString("TLS_KEY_FILE", "")

	// Port default tracks the serving mode so 8443 keeps its "TLS port"
	// meaning: 8443 for TLS, 8080 for plaintext h2c. Explicit PORT wins.
	defaultPort := "8080"
	if certFile != "" && keyFile != "" {
		defaultPort = "8443"
	}

	return &Config{
		Port:            utils.GetString("PORT", defaultPort), // Main authorization port
		TLSCertFile:     certFile,
		TLSKeyFile:      keyFile,
		LogLevel:        strings.ToLower(utils.GetString("LOG_LEVEL", "info")),
		ReadTimeout:     utils.GetInt("READ_TIMEOUT", 10),     // 10 seconds
		WriteTimeout:    utils.GetInt("WRITE_TIMEOUT", 10),    // 10 seconds
		ShutdownTimeout: utils.GetInt("SHUTDOWN_TIMEOUT", 15), // 15 seconds
		EnableMetrics:   utils.GetBool("ENABLE_METRICS", true),
		MetricsPort:     utils.GetString("METRICS_PORT", "9090"), // Dedicated plain-HTTP metrics port
		FailOpen:        utils.GetBool("FAIL_OPEN", true),        // Default: true (allow-all mode)
		AccessLog:       utils.GetString("ACCESS_LOG", "deny"),   // Default: log denials only
		// Inbound request limits (DoS hardening). Body default (4MiB) is far above
		// the WASM plugin's 256KiB authz-request cap, so real traffic is unaffected.
		MaxHeaderBytes:      utils.GetInt("MAX_HEADER_BYTES", 1<<20),              // 1 MiB
		MaxRequestBodyBytes: int64(utils.GetInt("MAX_REQUEST_BODY_BYTES", 4<<20)), // 4 MiB
		// WAF Integration
		WAFEnabled:       utils.GetBool("WAF_ENABLED", false), // Default: false (disabled)
		WAFURL:           utils.GetString("WAF_URL", "https://waf-service:8443"),
		WAFTimeout:       utils.GetInt("WAF_TIMEOUT", 5),
		WAFTLSSkipVerify: utils.GetBool("WAF_TLS_SKIP_VERIFY", false), // Default: false (secure by default)
		// WAF Resilience
		WAFMaxConcurrency:  int64(utils.GetInt("WAF_MAX_CONCURRENCY", 0)), // Default: 0 (unbounded)
		WAFBreakerEnabled:  utils.GetBool("WAF_BREAKER_ENABLED", true),    // Default: enabled
		WAFBreakerFailures: utils.GetUint32("WAF_BREAKER_FAILURES", 5),
		WAFBreakerOpenSecs: utils.GetInt("WAF_BREAKER_OPEN_SECS", 5),
	}
}
