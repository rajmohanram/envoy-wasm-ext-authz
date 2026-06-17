package main

import (
	"context"
	"crypto/sha256"
	"os"
	"strings"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/config"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/handlers"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/logger"
	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/metrics"
)

// configWatcher polls the config file and applies the hot-reloadable subset of
// the configuration without a restart. Polling (not fsnotify) is deliberate: it
// is robust across Docker bind mounts and Kubernetes ConfigMap symlink swaps,
// where inode-level file watches are unreliable. Only the dynamic subset
// (fail_open, access_log, log level, waf.exempt_paths) is applied; a change to a
// restart-only field is detected and logged but not applied.
type configWatcher struct {
	path     string
	interval time.Duration
	log      *logger.Logger
	handler  *handlers.AuthzHandler
	metrics  *metrics.Metrics
	current  *config.Config // last successfully-applied config (for diffing)
	lastHash [32]byte       // content hash of the last file we acted on
}

// newConfigWatcher builds a watcher seeded with the startup config and the
// current file content hash, so the first change (not the initial state) is what
// triggers a reload.
func newConfigWatcher(path string, current *config.Config, log *logger.Logger, h *handlers.AuthzHandler, m *metrics.Metrics) *configWatcher {
	w := &configWatcher{
		path:     path,
		interval: current.ReloadInterval,
		log:      log,
		handler:  h,
		metrics:  m,
		current:  current,
	}
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // G304: operator-set config path, same as startup load
		w.lastHash = sha256.Sum256(data)
	}
	return w
}

// run polls until the context is cancelled.
func (w *configWatcher) run(ctx context.Context) {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.poll()
		}
	}
}

// poll reads the config file and, if its content changed since the last action,
// reloads and applies the dynamic subset. A read error (e.g. a transient
// mid-update absence during a ConfigMap swap) is ignored — the service keeps
// running on the current config and retries next tick. A parse/validation error
// is logged once (the bad content's hash is remembered) and the current config
// is kept.
func (w *configWatcher) poll() {
	data, err := os.ReadFile(w.path) //nolint:gosec // G304: operator-set config path
	if err != nil {
		return
	}
	h := sha256.Sum256(data)
	if h == w.lastHash {
		return
	}

	newCfg, err := config.Load(w.path)
	if err != nil {
		w.log.Error("Config reload failed, keeping current config: %v", err)
		w.lastHash = h // don't re-log the same bad file every tick
		return
	}
	w.lastHash = h
	w.apply(newCfg)
	w.current = newCfg
}

// apply swaps the dynamic subset into the live components and reports what
// changed (and what would need a restart).
func (w *configWatcher) apply(n *config.Config) {
	w.handler.SetDynamic(n.FailOpen, n.AccessLog, n.WAFExemptPaths)
	w.log.SetLevelString(n.LogLevel)
	w.metrics.SetOperationState(n.FailOpen)
	w.logChanges(w.current, n)
}

// logChanges reports the applied dynamic changes (info) and any restart-only
// changes that were detected but NOT applied (warn).
func (w *configWatcher) logChanges(old, n *config.Config) {
	w.log.Info("Config reloaded from %s", w.path)
	if old.FailOpen != n.FailOpen {
		w.log.Info("  fail_open: %t -> %t", old.FailOpen, n.FailOpen)
	}
	if old.AccessLog != n.AccessLog {
		w.log.Info("  access_log: %s -> %s", old.AccessLog, n.AccessLog)
	}
	if old.LogLevel != n.LogLevel {
		w.log.Info("  log level: %s -> %s", old.LogLevel, n.LogLevel)
	}
	if !equalStrings(old.WAFExemptPaths, n.WAFExemptPaths) {
		w.log.Info("  waf.exempt_paths: %d -> %d path(s)", len(old.WAFExemptPaths), len(n.WAFExemptPaths))
	}
	if changed := restartOnlyChanges(old, n); len(changed) > 0 {
		w.log.Warn("Config change requires a restart to take effect (NOT applied): %s", strings.Join(changed, ", "))
	}
}

// restartOnlyChanges returns the names of changed fields that cannot be
// hot-applied (they are bound at startup: listeners, TLS, descriptor, async
// logger, WAF client, the watcher itself).
func restartOnlyChanges(o, n *config.Config) []string {
	var c []string
	add := func(name string, changed bool) {
		if changed {
			c = append(c, name)
		}
	}
	add("server.port", o.Port != n.Port)
	add("server.tls.cert_file", o.TLSCertFile != n.TLSCertFile)
	add("server.tls.key_file", o.TLSKeyFile != n.TLSKeyFile)
	add("server.read_timeout", o.ReadTimeout != n.ReadTimeout)
	add("server.write_timeout", o.WriteTimeout != n.WriteTimeout)
	add("server.shutdown_timeout", o.ShutdownTimeout != n.ShutdownTimeout)
	add("server.max_header_bytes", o.MaxHeaderBytes != n.MaxHeaderBytes)
	add("server.max_request_body_bytes", o.MaxRequestBodyBytes != n.MaxRequestBodyBytes)
	add("descriptor.file", o.DescriptorFile != n.DescriptorFile)
	add("logging.format", o.LogFormat != n.LogFormat)
	add("logging.async", o.LogAsync != n.LogAsync)
	add("logging.buffer_size", o.LogBufferSize != n.LogBufferSize)
	add("logging.drop_on_overflow", o.LogDropOnOverflow != n.LogDropOnOverflow)
	add("metrics.enabled", o.EnableMetrics != n.EnableMetrics)
	add("metrics.port", o.MetricsPort != n.MetricsPort)
	add("profiling.pprof_addr", o.PprofAddr != n.PprofAddr)
	add("waf.enabled", o.WAFEnabled != n.WAFEnabled)
	add("waf.url", o.WAFURL != n.WAFURL)
	add("waf.timeout", o.WAFTimeout != n.WAFTimeout)
	add("waf.tls_skip_verify", o.WAFTLSSkipVerify != n.WAFTLSSkipVerify)
	add("waf.max_concurrency", o.WAFMaxConcurrency != n.WAFMaxConcurrency)
	add("waf.breaker.enabled", o.WAFBreakerEnabled != n.WAFBreakerEnabled)
	add("waf.breaker.failures", o.WAFBreakerFailures != n.WAFBreakerFailures)
	add("waf.breaker.open_timeout", o.WAFBreakerOpenTimeout != n.WAFBreakerOpenTimeout)
	add("reload.enabled", o.ReloadEnabled != n.ReloadEnabled)
	add("reload.interval", o.ReloadInterval != n.ReloadInterval)
	return c
}

// equalStrings reports whether two string slices are element-wise equal.
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
