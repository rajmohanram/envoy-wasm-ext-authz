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
	_ "net/http/pprof" //nolint:gosec // G108: pprof is opt-in via PPROF_ADDR and binds localhost only (registers /debug/pprof)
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
	// Load configuration: defaults < YAML file (CONFIG_FILE, optional) < env.
	// Editing the mounted YAML + `docker restart` applies changes without a
	// container recreate (which env-var changes require).
	configPath := os.Getenv("CONFIG_FILE")
	if configPath == "" {
		configPath = "/app/config/authz-config.yaml"
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fatal: load config: %v\n", err)
		os.Exit(1)
	}

	// Initialize logger
	log := logger.New(logger.Options{
		Level:          cfg.LogLevel,
		Format:         cfg.LogFormat,
		Async:          cfg.LogAsync,
		BufferSize:     cfg.LogBufferSize,
		DropOnOverflow: cfg.LogDropOnOverflow,
	})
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
	if pprofAddr := cfg.PprofAddr; pprofAddr != "" {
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
	// Publish the operating posture (fail-open vs fail-closed) once at startup.
	m.SetOperationState(cfg.FailOpen)
	if cfg.EnableMetrics {
		log.Info("Metrics enabled on /metrics endpoint")
	}

	// Initialize WAF client if enabled
	var wafClient *waf.Client
	if cfg.WAFEnabled {
		wafClient = waf.NewClient(waf.Config{
			URL:             cfg.WAFURL,
			Timeout:         cfg.WAFTimeout,
			IdleConnTimeout: cfg.WAFIdleConnTimeout,
			SkipVerify:      cfg.WAFTLSSkipVerify,
			MaxConcurrency:  cfg.WAFMaxConcurrency,
			Breaker: waf.BreakerConfig{
				Enabled:     cfg.WAFBreakerEnabled,
				MaxFailures: cfg.WAFBreakerFailures,
				OpenTimeout: cfg.WAFBreakerOpenTimeout,
			},
		}, log)
		log.Info("WAF integration enabled: %s (timeout: %s)", cfg.WAFURL, cfg.WAFTimeout)
		// Expose live WAF gauges (in-flight calls, breaker state) via /metrics.
		m.BindWAF(wafClient)
	} else {
		log.Info("WAF integration disabled")
	}

	// Initialize descriptor store
	descriptorStore := descriptors.NewStore(log)

	// Load descriptor from file (MANDATORY)
	descriptorFile := cfg.DescriptorFile
	if descriptorFile == "" {
		log.Error("descriptor file is required but not set (config descriptor.file or DESCRIPTOR_FILE)")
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

	// Hot config reload: poll the config file and apply the dynamic subset
	// (fail_open, access_log, log level) without a restart.
	// Only meaningful when a config file is actually mounted.
	reloadCtx, reloadCancel := context.WithCancel(context.Background())
	defer reloadCancel()
	if cfg.ReloadEnabled {
		//nolint:gosec // G304/G703: configPath is the operator-set CONFIG_FILE (same source as the startup load), not attacker-controlled.
		if _, statErr := os.Stat(configPath); statErr == nil {
			w := newConfigWatcher(configPath, cfg, log, authzHandler, m)
			go w.run(reloadCtx)
			log.Info("Config hot reload enabled: polling %s every %s", configPath, cfg.ReloadInterval)
		} else {
			log.Info("Config hot reload skipped: no config file at %s", configPath)
		}
		// Descriptor hot reload: poll the .pb and swap a new, valid one into the
		// store without a restart (the WASM filter then pulls it on its next
		// periodic re-fetch).
		go watchDescriptor(reloadCtx, descriptorFile, descriptorName, descriptorStore, log, cfg.ReloadInterval)
		log.Info("Descriptor hot reload enabled: polling %s every %s", descriptorFile, cfg.ReloadInterval)
	}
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

	// Note: /metrics is intentionally NOT registered here. Prometheus metrics are
	// served on a dedicated plain-HTTP listener (METRICS_PORT, default 9090) so they
	// stay off the public TLS authz port and are reachable by internal scrapers.

	// Authorization endpoint - accept ALL paths (reverse proxy mode)
	// This catch-all must be registered last to not override specific handlers above
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Skip utility endpoints that are already registered
		if r.URL.Path == "/health" ||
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

	// TLS configuration (from config: TLS_CERT_FILE / TLS_KEY_FILE). The port
	// default already tracks this mode: 8443 with TLS, 8080 for plaintext h2c.
	certFile := cfg.TLSCertFile
	keyFile := cfg.TLSKeyFile

	// Setup primary HTTP server (port 8443 - main authorization)
	server := createHTTPServer(":"+cfg.Port, handler, cfg)

	// Optional dedicated Prometheus metrics server (MetricsPort, default 9090).
	// Always plain HTTP — kept off the public TLS authz port so internal scrapers
	// (e.g. Prometheus) can reach /metrics without TLS or authz semantics.
	var metricsServer *http.Server
	if cfg.EnableMetrics {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", m.Handler())
		metricsServer = createHTTPServer(":"+cfg.MetricsPort, metricsMux, cfg)
	}

	// Fatal listener errors are surfaced here so all servers can shut down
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
		log.Info("  - GET   /descriptors/:id?format=json (services/methods/schemas)")

		var err error
		if certFile != "" && keyFile != "" {
			log.Info("TLS enabled with HTTP/2 support (cert: %s, key: %s)", certFile, keyFile)
			err = server.ListenAndServeTLS(certFile, keyFile)
		} else {
			// h2c: Envoy's authz_cluster speaks prior-knowledge HTTP/2 over
			// plaintext loopback; without UnencryptedHTTP2 the stdlib would
			// silently downgrade this hop to HTTP/1.1. HTTP/1.1 stays enabled
			// for the container healthcheck (wget /health/live).
			var protocols http.Protocols
			protocols.SetHTTP1(true)
			protocols.SetUnencryptedHTTP2(true)
			server.Protocols = &protocols
			log.Info("Running without TLS (h2c: plaintext HTTP/2 + HTTP/1.1)")
			err = server.ListenAndServe()
		}

		if err != nil && err != http.ErrServerClosed {
			serverErr <- fmt.Errorf("main server: %w", err)
		}
	}()

	// Start the dedicated Prometheus metrics server in a goroutine (only when
	// enabled). Always plain HTTP, regardless of the main server's TLS config.
	if metricsServer != nil {
		go func() {
			log.Info("Metrics server starting on port %s (plain HTTP)", cfg.MetricsPort)
			log.Info("Endpoints:")
			log.Info("  - GET   /metrics         (Prometheus metrics)")

			if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				serverErr <- fmt.Errorf("metrics server: %w", err)
			}
		}()
	} else {
		log.Info("Metrics server disabled (ENABLE_METRICS=false)")
	}

	log.Info("Server started successfully")

	// Wait for an interrupt signal or a fatal server error, then shut down.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-quit:
		log.Info("Received signal %v, shutting down...", sig)
	case err := <-serverErr:
		log.Error("Fatal server error, shutting down: %v", err)
	}

	// Stop the config watcher before draining servers.
	reloadCancel()

	// Graceful shutdown with timeout
	ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()

	// Shutdown servers
	if err := server.Shutdown(ctx); err != nil {
		log.Error("Main server forced to shutdown: %v", err)
	} else {
		log.Info("Main server stopped gracefully")
	}

	if metricsServer != nil {
		if err := metricsServer.Shutdown(ctx); err != nil {
			log.Error("Metrics server forced to shutdown: %v", err)
		} else {
			log.Info("Metrics server stopped gracefully")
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
		ReadTimeout:       cfg.ReadTimeout,
		ReadHeaderTimeout: cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}
}
