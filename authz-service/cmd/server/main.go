package main

import (
	"context"
	"fmt"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/config"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/descriptors"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/handlers"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/middleware"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/waf"
	"net/http"
	_ "net/http/pprof" // registers /debug/pprof on its own listener (opt-in via PPROF_ADDR)
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"go.uber.org/automaxprocs/maxprocs"
)

// Version is the build version, injected at release time via
// -ldflags "-X main.Version=<semver>". Defaults to "dev" for local builds.
var Version = "dev"

func main() {
	// Load configuration
	cfg := config.Load()

	// Initialize logger
	log := logger.New(cfg.LogLevel)
	defer func() {
		if err := log.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to close logger: %v\n", err)
		}
	}()
	log.Info("=== gRPC Authorization Service (Reverse Proxy Mode) ===")
	log.Info("Version: %s", Version)

	// Align GOMAXPROCS with the container's CPU quota (cgroup). Without this, Go
	// sees all host cores under a k8s CPU limit and thrashes the scheduler.
	if _, err := maxprocs.Set(maxprocs.Logger(log.Info)); err != nil {
		log.Warn("Failed to set GOMAXPROCS from cgroup quota: %v", err)
	}

	// Log fail_open mode
	if cfg.FailOpen {
		log.Info("Mode: FAIL_OPEN (allow all requests)")
		log.Info("Description: All authorization requests will be ALLOWED immediately")
	} else {
		log.Info("Mode: FAIL_CLOSED (forward to WAF)")
		if cfg.WAFEnabled {
			log.Info("WAF integration enabled - requests will be forwarded for authorization")
		} else {
			log.Warn("WARNING: WAF not enabled - requests will be DENIED by default")
		}
	}

	log.Info("Log Level: %s", cfg.LogLevel)
	log.Info("Access logging: %s", cfg.AccessLog)

	// Optional pprof endpoint for performance profiling. Disabled unless
	// PPROF_ADDR is set; bind to localhost (e.g. "127.0.0.1:6060") since the
	// profiler exposes internal details and must not be publicly reachable.
	if pprofAddr := os.Getenv("PPROF_ADDR"); pprofAddr != "" {
		go func() {
			log.Info("pprof profiling endpoint listening on %s", pprofAddr)
			//nolint:gosec // pprof listener: operator-controlled, intended for localhost
			if err := http.ListenAndServe(pprofAddr, nil); err != nil && err != http.ErrServerClosed {
				log.Error("pprof server error: %v", err)
			}
		}()
	}

	// Initialize metrics
	m := metrics.New()
	if cfg.EnableMetrics {
		log.Info("Metrics enabled on /metrics endpoint")
	}

	// Initialize WAF client if enabled
	var wafClient *waf.Client
	if cfg.WAFEnabled {
		wafClient = waf.NewClient(waf.Config{
			URL:            cfg.WAFURL,
			Timeout:        time.Duration(cfg.WAFTimeout) * time.Second,
			SkipVerify:     cfg.WAFTLSSkipVerify,
			MaxConcurrency: cfg.WAFMaxConcurrency,
			Breaker: waf.BreakerConfig{
				Enabled:     cfg.WAFBreakerEnabled,
				MaxFailures: uint32(cfg.WAFBreakerFailures),
				OpenTimeout: time.Duration(cfg.WAFBreakerOpenSecs) * time.Second,
			},
		}, log)
		log.Info("WAF integration enabled: %s (timeout: %ds)", cfg.WAFURL, cfg.WAFTimeout)
		// Expose live WAF gauges (in-flight calls, breaker state) via /metrics.
		m.BindWAF(wafClient)
	} else {
		log.Info("WAF integration disabled")
	}

	// Initialize descriptor store
	descriptorStore := descriptors.NewStore(log)

	// Load descriptor from file (MANDATORY)
	descriptorFile := os.Getenv("DESCRIPTOR_FILE")
	if descriptorFile == "" {
		log.Error("DESCRIPTOR_FILE environment variable is required but not set")
		log.Error("Please set DESCRIPTOR_FILE to the path of your proto descriptor file")
		os.Exit(1)
	}

	// Extract the base filename from the path to use as the descriptor name
	descriptorName := filepath.Base(descriptorFile)
	if err := descriptorStore.LoadFromFile(descriptorName, descriptorFile); err != nil {
		log.Error("Failed to load descriptor from file %s: %v", descriptorFile, err)
		log.Error("Cannot start without valid descriptor file")
		os.Exit(1)
	}

	log.Info("Descriptor '%s' loaded from: %s", descriptorName, descriptorFile)
	log.Info("Descriptors loaded: %d", descriptorStore.Count())

	// Initialize handlers
	authzHandler := handlers.NewAuthzHandler(log, m, cfg.FailOpen, wafClient, cfg.WAFEnabled, cfg.AccessLog)
	healthHandler := handlers.NewHealthHandler(log, Version)
	descriptorHandler := handlers.NewDescriptorHandler(descriptorStore, log)

	// Readiness reflects whether correct decisions can be made: in fail-closed
	// mode, report not-ready while the WAF circuit breaker is open so traffic is
	// routed away from a node that can currently only deny.
	readinessHandler := handlers.NewReadinessHandler(log, func() (bool, string) {
		if !cfg.FailOpen && wafClient != nil && !wafClient.Ready() {
			return false, "WAF circuit breaker open"
		}
		return true, ""
	})

	// Setup HTTP server with reverse proxy pattern
	mux := http.NewServeMux()

	// Utility endpoints (fixed paths)
	mux.Handle("/health", healthHandler)          // liveness alias (backward compatible)
	mux.Handle("/health/live", healthHandler)     // liveness: process is up
	mux.Handle("/health/ready", readinessHandler) // readiness: can serve correct decisions
	mux.Handle("/descriptors", descriptorHandler)
	mux.Handle("/descriptors/", descriptorHandler)

	if cfg.EnableMetrics {
		mux.Handle("/metrics", m.Handler())
	}

	// Authorization endpoint - accept ALL paths (reverse proxy mode)
	// This catch-all must be registered last to not override specific handlers above
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Skip utility endpoints that are already registered
		if r.URL.Path == "/health" ||
			r.URL.Path == "/metrics" ||
			strings.HasPrefix(r.URL.Path, "/descriptors") {
			http.NotFound(w, r)
			return
		}

		// All other paths go to authz handler
		authzHandler.ServeHTTP(w, r)
	})

	// Apply middleware: body-size limit (DoS hardening) wrapped by panic recovery.
	// Rate limiting, logging, and request IDs are handled by Envoy.
	var handler http.Handler = mux
	handler = middleware.BodyLimit(cfg.MaxRequestBodyBytes)(handler)
	handler = middleware.PanicRecovery(log, m)(handler)

	if cfg.MaxRequestBodyBytes > 0 {
		log.Info("Middleware enabled: panic-recovery + body-limit (%d bytes)", cfg.MaxRequestBodyBytes)
	} else {
		log.Info("Middleware enabled: panic-recovery (body-limit disabled)")
	}

	// Get TLS configuration from environment variables
	certFile := os.Getenv("TLS_CERT_FILE")
	keyFile := os.Getenv("TLS_KEY_FILE")

	// Setup primary HTTP server (port 443 - main authorization)
	server := createHTTPServer(":"+cfg.Port, handler, cfg)

	// Optional WAF-proxy server (WAFProxyPort, default 8443). Only needed for the
	// inline-WAF model where the WAF re-injects approved traffic into Envoy and
	// this endpoint terminates it with 200. Off by default — when Envoy answers
	// X-WAF-Inspection traffic itself (direct_response), this server is unused.
	var wafProxyServer *http.Server
	if cfg.WAFProxyEnabled {
		wafProxyMux := http.NewServeMux()
		wafProxyMux.Handle("/health", healthHandler)
		wafProxyMux.Handle("/", handlers.NewWafProxyHandler(log))

		var wafProxyHandlerWrapped http.Handler = wafProxyMux
		wafProxyHandlerWrapped = middleware.PanicRecovery(log, m)(wafProxyHandlerWrapped)

		wafProxyServer = createHTTPServer(":"+cfg.WAFProxyPort, wafProxyHandlerWrapped, cfg)
	}

	// Fatal listener errors are surfaced here so both servers can shut down
	// gracefully and the logger can flush (log.Fatal would os.Exit and skip that).
	serverErr := make(chan error, 2)

	// Start server in a goroutine
	go func() {
		log.Info("Main server starting on port %s", cfg.Port)
		log.Info("Endpoints:")
		log.Info("  - ANY   /*               (authorization - WASM calls this)")
		log.Info("  - GET   /health          (health check)")
		log.Info("  - GET   /descriptors     (list proto descriptors)")
		log.Info("  - GET   /descriptors/:id (get specific descriptor)")
		if cfg.EnableMetrics {
			log.Info("  - GET   /metrics         (performance metrics)")
		}

		var err error
		if certFile != "" && keyFile != "" {
			log.Info("TLS enabled with HTTP/2 support (cert: %s, key: %s)", certFile, keyFile)
			err = server.ListenAndServeTLS(certFile, keyFile)
		} else {
			log.Info("Running without TLS (plain HTTP/1.1)")
			err = server.ListenAndServe()
		}

		if err != nil && err != http.ErrServerClosed {
			serverErr <- fmt.Errorf("main server: %w", err)
		}
	}()

	// Start the optional WAF proxy server in a goroutine (only when enabled).
	if wafProxyServer != nil {
		go func() {
			log.Info("WAF proxy server starting on port %s", cfg.WAFProxyPort)
			log.Info("Endpoints:")
			log.Info("  - GET   /health          (health check)")
			log.Info("  - ANY   /*               (WAF proxy - accepts traffic from WAF with X-WAF-Inspection header)")

			var err error
			if certFile != "" && keyFile != "" {
				err = wafProxyServer.ListenAndServeTLS(certFile, keyFile)
			} else {
				err = wafProxyServer.ListenAndServe()
			}

			if err != nil && err != http.ErrServerClosed {
				serverErr <- fmt.Errorf("WAF proxy server: %w", err)
			}
		}()
	} else {
		log.Info("WAF proxy server disabled (WAF_PROXY_ENABLED=false) — Envoy answers X-WAF-Inspection traffic directly")
	}

	log.Info("Server started successfully")

	// Wait for an interrupt signal or a fatal server error, then shut down both.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-quit:
		log.Info("Received signal %v, shutting down...", sig)
	case err := <-serverErr:
		log.Error("Fatal server error, shutting down: %v", err)
	}

	// Graceful shutdown with timeout
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout)*time.Second)
	defer cancel()

	// Shutdown both servers
	if err := server.Shutdown(ctx); err != nil {
		log.Error("Main server forced to shutdown: %v", err)
	} else {
		log.Info("Main server stopped gracefully")
	}

	if wafProxyServer != nil {
		if err := wafProxyServer.Shutdown(ctx); err != nil {
			log.Error("WAF proxy server forced to shutdown: %v", err)
		} else {
			log.Info("WAF proxy server stopped gracefully")
		}
	}

	log.Info("Shutdown complete")

	// Flush logger before exit to ensure all logs are written
	if err := log.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to flush logs: %v\n", err)
	}
}

// createHTTPServer creates an HTTP server with common configuration.
// ReadHeaderTimeout bounds the header-read phase (Slowloris protection) and
// MaxHeaderBytes caps header size to limit memory-exhaustion attacks.
func createHTTPServer(addr string, handler http.Handler, cfg *config.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadTimeout:       time.Duration(cfg.ReadTimeout) * time.Second,
		ReadHeaderTimeout: time.Duration(cfg.ReadTimeout) * time.Second,
		WriteTimeout:      time.Duration(cfg.WriteTimeout) * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}
}
