// Package config loads the authorization service configuration from three
// layers, lowest to highest priority:
//
//  1. Built-in defaults (production-safe; see defaults()).
//  2. A YAML config file, when CONFIG_FILE points at one that exists. Only the
//     keys present in the file override the defaults; the file is optional.
//  3. Environment variables — any set var overrides the file/default for that
//     key, preserving 12-factor overrides and full backward compatibility with
//     the original env-only deployments.
//
// Mounting the YAML file means a config change is an edit + `docker restart`
// (the process re-reads on startup) instead of a container recreate, which env
// changes require.
//
// Durations accept Go duration strings ("10s", "500ms") or a bare number of
// seconds. Byte sizes accept human-readable units ("1MiB", "4MiB") or a raw
// byte count. See config.example.yaml for the full schema.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"strings"
	"time"

	"github.com/rajmohanram/envoy-wasm-ext-authz/authz-service/internal/utils"
	"gopkg.in/yaml.v3"
)

// Config holds all service configuration, resolved from defaults + file + env.
type Config struct {
	// Server
	Port                string        // Main authorization port ("" → derived from TLS: 8443 w/ TLS, else 8080)
	TLSCertFile         string        // TLS certificate path; empty disables TLS
	TLSKeyFile          string        // TLS private key path; empty disables TLS
	ReadTimeout         time.Duration // HTTP server read timeout
	WriteTimeout        time.Duration // HTTP server write timeout
	ShutdownTimeout     time.Duration // Graceful shutdown timeout
	MaxHeaderBytes      int           // Max request header size in bytes
	MaxRequestBodyBytes int64         // Max request body size in bytes (0 = unlimited)
	// Descriptor
	DescriptorFile string // Proto descriptor set path (required)
	// Authorization
	FailOpen bool // true = allow all; false = delegate to WAF
	// Logging
	LogLevel          string // debug | info | warn | error
	LogFormat         string // json | console
	AccessLog         string // deny | all | off
	LogAsync          bool   // async (non-blocking) logging
	LogBufferSize     int    // async ring-buffer size
	LogDropOnOverflow bool   // drop logs instead of blocking when the buffer is full
	// Metrics
	EnableMetrics bool   // Enable the /metrics endpoint
	MetricsPort   string // Dedicated plain-HTTP Prometheus metrics port
	// Profiling
	PprofAddr string // net/http/pprof listen address; empty disables
	// WAF integration
	WAFEnabled       bool          // Enable WAF integration
	WAFURL           string        // WAF service base URL
	WAFTimeout       time.Duration // Per-call WAF timeout
	WAFTLSSkipVerify bool          // Skip WAF TLS verification (dev only)
	// Idle keep-alive connections to the WAF are retired after this. Set it BELOW
	// the WAF/LB's own idle-close so authz drops a connection before the peer does
	// — otherwise, under low traffic, a reaped-but-still-pooled connection is
	// reused and the POST fails ("WAF unavailable"), since Go can't retry a body.
	WAFIdleConnTimeout time.Duration
	// WAF resilience
	WAFMaxConcurrency     int64         // Max in-flight WAF calls (0 = unbounded)
	WAFBreakerEnabled     bool          // Enable the WAF circuit breaker
	WAFBreakerFailures    uint32        // Consecutive failures before the breaker opens
	WAFBreakerOpenTimeout time.Duration // How long the breaker stays open before probing
	// Hot reload (config file watcher)
	ReloadEnabled  bool          // Poll the config file and apply the dynamic subset without a restart
	ReloadInterval time.Duration // How often the watcher polls the config file
}

// defaults returns the built-in, production-safe configuration. Port is left
// empty here and derived from the TLS settings after all layers are applied.
func defaults() *Config {
	return &Config{
		ReadTimeout:           10 * time.Second,
		WriteTimeout:          10 * time.Second,
		ShutdownTimeout:       15 * time.Second,
		MaxHeaderBytes:        1 << 20, // 1 MiB
		MaxRequestBodyBytes:   4 << 20, // 4 MiB
		FailOpen:              true,
		LogLevel:              "info",
		LogFormat:             "json",
		AccessLog:             "deny",
		LogAsync:              true,
		LogBufferSize:         5000,
		LogDropOnOverflow:     true,
		EnableMetrics:         true,
		MetricsPort:           "9090",
		WAFEnabled:            false,
		WAFURL:                "https://waf-service:8443",
		WAFTimeout:            5 * time.Second,
		WAFTLSSkipVerify:      false,
		WAFIdleConnTimeout:    30 * time.Second,
		WAFMaxConcurrency:     0,
		WAFBreakerEnabled:     true,
		WAFBreakerFailures:    5,
		WAFBreakerOpenTimeout: 5 * time.Second,
		ReloadEnabled:         true,
		ReloadInterval:        10 * time.Second,
	}
}

// Load resolves the configuration: defaults, then the YAML file at path (if it
// exists), then environment overrides. It returns an error on a malformed/
// unreadable file or an invalid value — the service should fail fast rather than
// run with silently-wrong config. An empty path, or a path that does not exist,
// is not an error (the service runs on defaults + env, exactly as before).
func Load(path string) (*Config, error) {
	var data []byte
	if path != "" {
		//nolint:gosec // G304: path is the operator-set CONFIG_FILE (or its fixed default), not attacker-controlled.
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			data = b
		case errors.Is(err, fs.ErrNotExist):
			// Optional file absent → defaults + env only.
		default:
			return nil, fmt.Errorf("config file %s: %w", path, err)
		}
	}
	cfg, err := LoadBytes(data)
	if err != nil && path != "" {
		return nil, fmt.Errorf("config file %s: %w", path, err)
	}
	return cfg, err
}

// LoadBytes resolves the configuration from already-read YAML bytes (nil/empty =
// no file → defaults + env). The hot-reload watcher uses this so the parsed
// config is built from the EXACT bytes it hashed — eliminating the re-read TOCTOU
// where a concurrent file swap could make the hash and the parsed config disagree.
func LoadBytes(data []byte) (*Config, error) {
	cfg := defaults()

	if len(data) > 0 {
		if err := applyYAML(cfg, data); err != nil {
			return nil, err
		}
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	// Port default tracks the serving mode so 8443 keeps its "TLS port" meaning.
	if cfg.Port == "" {
		cfg.Port = "8080"
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			cfg.Port = "8443"
		}
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// yamlConfig mirrors the on-disk YAML schema. Strings are empty-means-absent;
// duration/size fields are strings parsed after unmarshal; bool/number fields
// are pointers so an explicit false/0 is distinguishable from "absent".
type yamlConfig struct {
	Server struct {
		Port                string `yaml:"port"`
		ReadTimeout         string `yaml:"read_timeout"`
		WriteTimeout        string `yaml:"write_timeout"`
		ShutdownTimeout     string `yaml:"shutdown_timeout"`
		MaxHeaderBytes      string `yaml:"max_header_bytes"`
		MaxRequestBodyBytes string `yaml:"max_request_body_bytes"`
		TLS                 struct {
			CertFile string `yaml:"cert_file"`
			KeyFile  string `yaml:"key_file"`
		} `yaml:"tls"`
	} `yaml:"server"`
	Descriptor struct {
		File string `yaml:"file"`
	} `yaml:"descriptor"`
	Authorization struct {
		FailOpen *bool `yaml:"fail_open"`
	} `yaml:"authorization"`
	Logging struct {
		Level          string `yaml:"level"`
		Format         string `yaml:"format"`
		AccessLog      string `yaml:"access_log"`
		Async          *bool  `yaml:"async"`
		BufferSize     *int   `yaml:"buffer_size"`
		DropOnOverflow *bool  `yaml:"drop_on_overflow"`
	} `yaml:"logging"`
	Metrics struct {
		Enabled *bool  `yaml:"enabled"`
		Port    string `yaml:"port"`
	} `yaml:"metrics"`
	Profiling struct {
		PprofAddr string `yaml:"pprof_addr"`
	} `yaml:"profiling"`
	WAF struct {
		Enabled         *bool  `yaml:"enabled"`
		URL             string `yaml:"url"`
		Timeout         string `yaml:"timeout"`
		IdleConnTimeout string `yaml:"idle_conn_timeout"`
		TLSSkipVerify   *bool  `yaml:"tls_skip_verify"`
		MaxConcurrency  *int64 `yaml:"max_concurrency"`
		Breaker         struct {
			Enabled     *bool   `yaml:"enabled"`
			Failures    *uint32 `yaml:"failures"`
			OpenTimeout string  `yaml:"open_timeout"`
		} `yaml:"breaker"`
	} `yaml:"waf"`
	Reload struct {
		Enabled  *bool  `yaml:"enabled"`
		Interval string `yaml:"interval"`
	} `yaml:"reload"`
}

// applyYAML overlays the keys present in the YAML document onto cfg. Strict
// unmarshal rejects unknown keys so a typo'd setting fails fast instead of being
// silently ignored.
func applyYAML(cfg *Config, data []byte) error {
	var y yamlConfig
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&y); err != nil {
		return err
	}

	setStr(&cfg.Port, y.Server.Port)
	setStr(&cfg.TLSCertFile, y.Server.TLS.CertFile)
	setStr(&cfg.TLSKeyFile, y.Server.TLS.KeyFile)
	if err := setDur(&cfg.ReadTimeout, y.Server.ReadTimeout); err != nil {
		return err
	}
	if err := setDur(&cfg.WriteTimeout, y.Server.WriteTimeout); err != nil {
		return err
	}
	if err := setDur(&cfg.ShutdownTimeout, y.Server.ShutdownTimeout); err != nil {
		return err
	}
	if err := setBytesInt(&cfg.MaxHeaderBytes, y.Server.MaxHeaderBytes); err != nil {
		return err
	}
	if err := setBytesInt64(&cfg.MaxRequestBodyBytes, y.Server.MaxRequestBodyBytes); err != nil {
		return err
	}

	setStr(&cfg.DescriptorFile, y.Descriptor.File)
	setBool(&cfg.FailOpen, y.Authorization.FailOpen)

	setStr(&cfg.LogLevel, y.Logging.Level)
	setStr(&cfg.LogFormat, y.Logging.Format)
	setStr(&cfg.AccessLog, y.Logging.AccessLog)
	setBool(&cfg.LogAsync, y.Logging.Async)
	setInt(&cfg.LogBufferSize, y.Logging.BufferSize)
	setBool(&cfg.LogDropOnOverflow, y.Logging.DropOnOverflow)

	setBool(&cfg.EnableMetrics, y.Metrics.Enabled)
	setStr(&cfg.MetricsPort, y.Metrics.Port)

	setStr(&cfg.PprofAddr, y.Profiling.PprofAddr)

	setBool(&cfg.WAFEnabled, y.WAF.Enabled)
	setStr(&cfg.WAFURL, y.WAF.URL)
	if err := setDur(&cfg.WAFIdleConnTimeout, y.WAF.IdleConnTimeout); err != nil {
		return err
	}
	if err := setDur(&cfg.WAFTimeout, y.WAF.Timeout); err != nil {
		return err
	}
	setBool(&cfg.WAFTLSSkipVerify, y.WAF.TLSSkipVerify)
	if y.WAF.MaxConcurrency != nil {
		cfg.WAFMaxConcurrency = *y.WAF.MaxConcurrency
	}
	setBool(&cfg.WAFBreakerEnabled, y.WAF.Breaker.Enabled)
	if y.WAF.Breaker.Failures != nil {
		cfg.WAFBreakerFailures = *y.WAF.Breaker.Failures
	}
	if err := setDur(&cfg.WAFBreakerOpenTimeout, y.WAF.Breaker.OpenTimeout); err != nil {
		return err
	}

	setBool(&cfg.ReloadEnabled, y.Reload.Enabled)
	return setDur(&cfg.ReloadInterval, y.Reload.Interval)
}

// envOverlay applies env-var overrides, recording the FIRST parse error. A
// variable that is SET but invalid (bad duration/int/bool/bytes) fails startup —
// consistent with the YAML path — instead of being silently ignored. Each method
// unwraps a util getter's (value, error) result so the call sites stay flat.
type envOverlay struct{ err error }

func (e *envOverlay) rec(err error) {
	if err != nil && e.err == nil {
		e.err = err
	}
}
func (e *envOverlay) boolean(v bool, err error) bool { e.rec(err); return v }
func (e *envOverlay) integer(v int, err error) int   { e.rec(err); return v }
func (e *envOverlay) uint32(v uint32, err error) uint32 {
	e.rec(err)
	return v
}
func (e *envOverlay) duration(v time.Duration, err error) time.Duration { e.rec(err); return v }
func (e *envOverlay) bytes(v int64, err error) int64                    { e.rec(err); return v }

// applyEnvOverrides lets any set environment variable win over the file/default
// value by passing the current value as the fallback. A set-but-invalid variable
// returns an error (startup fails) rather than being silently dropped.
func applyEnvOverrides(cfg *Config) error {
	e := &envOverlay{}
	cfg.Port = utils.GetString("PORT", cfg.Port)
	cfg.TLSCertFile = utils.GetString("TLS_CERT_FILE", cfg.TLSCertFile)
	cfg.TLSKeyFile = utils.GetString("TLS_KEY_FILE", cfg.TLSKeyFile)
	cfg.ReadTimeout = e.duration(utils.GetDuration("READ_TIMEOUT", cfg.ReadTimeout))
	cfg.WriteTimeout = e.duration(utils.GetDuration("WRITE_TIMEOUT", cfg.WriteTimeout))
	cfg.ShutdownTimeout = e.duration(utils.GetDuration("SHUTDOWN_TIMEOUT", cfg.ShutdownTimeout))
	cfg.MaxHeaderBytes = int64ToInt(e.bytes(utils.GetBytes("MAX_HEADER_BYTES", int64(cfg.MaxHeaderBytes))))
	cfg.MaxRequestBodyBytes = e.bytes(utils.GetBytes("MAX_REQUEST_BODY_BYTES", cfg.MaxRequestBodyBytes))

	cfg.DescriptorFile = utils.GetString("DESCRIPTOR_FILE", cfg.DescriptorFile)
	cfg.FailOpen = e.boolean(utils.GetBool("FAIL_OPEN", cfg.FailOpen))

	cfg.LogLevel = utils.GetString("LOG_LEVEL", cfg.LogLevel)
	cfg.LogFormat = utils.GetString("LOG_FORMAT", cfg.LogFormat)
	cfg.AccessLog = utils.GetString("ACCESS_LOG", cfg.AccessLog)
	cfg.LogAsync = e.boolean(utils.GetBool("LOG_ASYNC", cfg.LogAsync))
	cfg.LogBufferSize = e.integer(utils.GetInt("LOG_BUFFER_SIZE", cfg.LogBufferSize))
	cfg.LogDropOnOverflow = e.boolean(utils.GetBool("LOG_DROP_ON_OVERFLOW", cfg.LogDropOnOverflow))

	cfg.EnableMetrics = e.boolean(utils.GetBool("ENABLE_METRICS", cfg.EnableMetrics))
	cfg.MetricsPort = utils.GetString("METRICS_PORT", cfg.MetricsPort)

	cfg.PprofAddr = utils.GetString("PPROF_ADDR", cfg.PprofAddr)

	cfg.WAFEnabled = e.boolean(utils.GetBool("WAF_ENABLED", cfg.WAFEnabled))
	cfg.WAFURL = utils.GetString("WAF_URL", cfg.WAFURL)
	cfg.WAFTimeout = e.duration(utils.GetDuration("WAF_TIMEOUT", cfg.WAFTimeout))
	cfg.WAFIdleConnTimeout = e.duration(utils.GetDuration("WAF_IDLE_CONN_TIMEOUT", cfg.WAFIdleConnTimeout))
	cfg.WAFTLSSkipVerify = e.boolean(utils.GetBool("WAF_TLS_SKIP_VERIFY", cfg.WAFTLSSkipVerify))
	cfg.WAFMaxConcurrency = int64(e.integer(utils.GetInt("WAF_MAX_CONCURRENCY", int(cfg.WAFMaxConcurrency))))
	cfg.WAFBreakerEnabled = e.boolean(utils.GetBool("WAF_BREAKER_ENABLED", cfg.WAFBreakerEnabled))
	cfg.WAFBreakerFailures = e.uint32(utils.GetUint32("WAF_BREAKER_FAILURES", cfg.WAFBreakerFailures))
	cfg.WAFBreakerOpenTimeout = e.duration(utils.GetDuration("WAF_BREAKER_OPEN_SECS", cfg.WAFBreakerOpenTimeout))

	cfg.ReloadEnabled = e.boolean(utils.GetBool("CONFIG_RELOAD_ENABLED", cfg.ReloadEnabled))
	cfg.ReloadInterval = e.duration(utils.GetDuration("CONFIG_RELOAD_INTERVAL", cfg.ReloadInterval))
	return e.err
}

// validate normalizes case-insensitive enums and rejects invalid values.
func (c *Config) validate() error {
	c.LogLevel = strings.ToLower(c.LogLevel)
	c.LogFormat = strings.ToLower(c.LogFormat)
	c.AccessLog = strings.ToLower(c.AccessLog)

	if !oneOf(c.LogLevel, "debug", "info", "warn", "error") {
		return fmt.Errorf("invalid logging.level %q (want debug|info|warn|error)", c.LogLevel)
	}
	if !oneOf(c.LogFormat, "json", "console") {
		return fmt.Errorf("invalid logging.format %q (want json|console)", c.LogFormat)
	}
	if !oneOf(c.AccessLog, "deny", "all", "off") {
		return fmt.Errorf("invalid logging.access_log %q (want deny|all|off)", c.AccessLog)
	}
	// A sub-second poll would hammer the filesystem for no benefit; require ≥1s
	// when the watcher is enabled.
	if c.ReloadEnabled && c.ReloadInterval < time.Second {
		return fmt.Errorf("invalid reload.interval %s (must be >= 1s)", c.ReloadInterval)
	}
	return nil
}

// --- small overlay helpers (empty string / nil pointer == "not set") ---

func setStr(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

func setBool(dst *bool, v *bool) {
	if v != nil {
		*dst = *v
	}
}

func setInt(dst *int, v *int) {
	if v != nil {
		*dst = *v
	}
}

func setDur(dst *time.Duration, v string) error {
	if v == "" {
		return nil
	}
	d, err := utils.ParseDuration(v)
	if err != nil {
		return err
	}
	*dst = d
	return nil
}

func setBytesInt(dst *int, v string) error {
	if v == "" {
		return nil
	}
	b, err := utils.ParseBytes(v)
	if err != nil {
		return err
	}
	*dst = int64ToInt(b)
	return nil
}

// int64ToInt narrows a byte-size int64 to int, clamping to [0, MaxInt32] so the
// conversion is safe on 32-bit platforms (CodeQL G115 / integer-overflow).
// Header/body size limits never legitimately approach this bound.
func int64ToInt(v int64) int {
	switch {
	case v < 0:
		return 0
	case v > math.MaxInt32:
		return math.MaxInt32
	default:
		return int(v)
	}
}

func setBytesInt64(dst *int64, v string) error {
	if v == "" {
		return nil
	}
	b, err := utils.ParseBytes(v)
	if err != nil {
		return err
	}
	*dst = b
	return nil
}

func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}
