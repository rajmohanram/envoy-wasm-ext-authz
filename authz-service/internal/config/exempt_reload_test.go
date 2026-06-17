package config

import (
	"testing"
	"time"
)

func TestLoadExemptPathsYAML(t *testing.T) {
	path := writeTemp(t, `
waf:
  exempt_paths:
    - /uos.UniversalOrchestrationService/SendLogs
    - "  /uos.UniversalOrchestrationService/GetProfileCall  "
    - ""
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{
		"/uos.UniversalOrchestrationService/SendLogs",
		"/uos.UniversalOrchestrationService/GetProfileCall", // trimmed
	}
	if len(cfg.WAFExemptPaths) != len(want) {
		t.Fatalf("exempt_paths = %v, want %v (blank dropped, whitespace trimmed)", cfg.WAFExemptPaths, want)
	}
	for i := range want {
		if cfg.WAFExemptPaths[i] != want[i] {
			t.Errorf("exempt_paths[%d] = %q, want %q", i, cfg.WAFExemptPaths[i], want[i])
		}
	}
}

func TestExemptPathsEnvOverridesFile(t *testing.T) {
	path := writeTemp(t, `
waf:
  exempt_paths:
    - /from-file
`)
	t.Setenv("WAF_EXEMPT_PATHS", "/a, /b ,/c")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"/a", "/b", "/c"}
	if len(cfg.WAFExemptPaths) != 3 || cfg.WAFExemptPaths[0] != want[0] || cfg.WAFExemptPaths[2] != want[2] {
		t.Errorf("env override = %v, want %v", cfg.WAFExemptPaths, want)
	}
}

func TestReloadDefaultsAndYAML(t *testing.T) {
	// Defaults: enabled, 10s.
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.ReloadEnabled || cfg.ReloadInterval != 10*time.Second {
		t.Errorf("reload defaults = %t/%v, want true/10s", cfg.ReloadEnabled, cfg.ReloadInterval)
	}

	path := writeTemp(t, `
reload:
  enabled: false
  interval: 30s
`)
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ReloadEnabled || cfg.ReloadInterval != 30*time.Second {
		t.Errorf("reload yaml = %t/%v, want false/30s", cfg.ReloadEnabled, cfg.ReloadInterval)
	}
}

func TestReloadIntervalTooSmallRejected(t *testing.T) {
	path := writeTemp(t, `
reload:
  enabled: true
  interval: 200ms
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for sub-second reload.interval, got nil")
	}
}
