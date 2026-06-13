package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTemp writes content to a temp file and returns its path.
func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaultsOnly(t *testing.T) {
	cfg, err := Load("") // no file, no env
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LogLevel != "info" || cfg.LogFormat != "json" || cfg.AccessLog != "deny" {
		t.Errorf("logging defaults wrong: %+v", cfg)
	}
	if cfg.FailOpen != true || cfg.WAFEnabled != false {
		t.Errorf("authz/waf defaults wrong: %+v", cfg)
	}
	if cfg.ReadTimeout != 10*time.Second || cfg.WAFTimeout != 5*time.Second {
		t.Errorf("timeout defaults wrong: %v / %v", cfg.ReadTimeout, cfg.WAFTimeout)
	}
	if cfg.MaxRequestBodyBytes != 4<<20 {
		t.Errorf("body default = %d, want %d", cfg.MaxRequestBodyBytes, 4<<20)
	}
	if cfg.Port != "8080" {
		t.Errorf("port default = %q, want 8080 (no TLS)", cfg.Port)
	}
}

func TestLoadYAMLOverlay(t *testing.T) {
	path := writeTemp(t, `
server:
  read_timeout: 30s
  max_request_body_bytes: 8MiB
authorization:
  fail_open: false
logging:
  level: debug
  format: console
waf:
  enabled: true
  timeout: 750ms
  breaker:
    failures: 9
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Present keys override...
	if cfg.ReadTimeout != 30*time.Second {
		t.Errorf("read_timeout = %v, want 30s", cfg.ReadTimeout)
	}
	if cfg.MaxRequestBodyBytes != 8<<20 {
		t.Errorf("body = %d, want 8MiB", cfg.MaxRequestBodyBytes)
	}
	if cfg.FailOpen != false || cfg.LogLevel != "debug" || cfg.LogFormat != "console" {
		t.Errorf("overlay wrong: %+v", cfg)
	}
	if !cfg.WAFEnabled || cfg.WAFTimeout != 750*time.Millisecond || cfg.WAFBreakerFailures != 9 {
		t.Errorf("waf overlay wrong: %+v", cfg)
	}
	// ...absent keys keep defaults.
	if cfg.WriteTimeout != 10*time.Second || cfg.AccessLog != "deny" {
		t.Errorf("absent keys not defaulted: %+v", cfg)
	}
}

func TestEnvOverridesYAML(t *testing.T) {
	path := writeTemp(t, "logging:\n  level: debug\n")
	t.Setenv("LOG_LEVEL", "warn") // env wins over file
	t.Setenv("WAF_TIMEOUT", "3")  // bare-int seconds still works
	t.Setenv("MAX_HEADER_BYTES", "2MiB")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LogLevel != "warn" {
		t.Errorf("env override: level = %q, want warn", cfg.LogLevel)
	}
	if cfg.WAFTimeout != 3*time.Second {
		t.Errorf("env WAF_TIMEOUT=3 → %v, want 3s", cfg.WAFTimeout)
	}
	if cfg.MaxHeaderBytes != 2<<20 {
		t.Errorf("env MAX_HEADER_BYTES=2MiB → %d", cfg.MaxHeaderBytes)
	}
}

func TestPortDerivedFromTLS(t *testing.T) {
	path := writeTemp(t, "server:\n  tls:\n    cert_file: /c.pem\n    key_file: /k.pem\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Port != "8443" {
		t.Errorf("port with TLS = %q, want 8443", cfg.Port)
	}
}

func TestLoadErrors(t *testing.T) {
	t.Run("malformed yaml", func(t *testing.T) {
		if _, err := Load(writeTemp(t, "server: [this is not a map")); err == nil {
			t.Error("expected error for malformed YAML")
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		if _, err := Load(writeTemp(t, "server:\n  bogus_key: 1\n")); err == nil {
			t.Error("expected error for unknown key (strict)")
		}
	})
	t.Run("bad duration", func(t *testing.T) {
		if _, err := Load(writeTemp(t, "server:\n  read_timeout: 10furlongs\n")); err == nil {
			t.Error("expected error for bad duration")
		}
	})
	t.Run("bad enum", func(t *testing.T) {
		if _, err := Load(writeTemp(t, "logging:\n  access_log: maybe\n")); err == nil {
			t.Error("expected error for invalid access_log")
		}
	})
	t.Run("missing file is not an error", func(t *testing.T) {
		if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err != nil {
			t.Errorf("absent file should fall back to defaults, got %v", err)
		}
	})
	t.Run("set-but-invalid env var fails loud (not silently defaulted)", func(t *testing.T) {
		t.Setenv("WAF_TIMEOUT", "10furlongs")
		if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
			t.Error("expected error for a set-but-invalid env override")
		}
	})
	t.Run("unset env var is not an error", func(t *testing.T) {
		// Sanity: the strict env layer must not reject an absent variable.
		if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); err != nil {
			t.Errorf("unset env should fall back to defaults, got %v", err)
		}
	})
}
