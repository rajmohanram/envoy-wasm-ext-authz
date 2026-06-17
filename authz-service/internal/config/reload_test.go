package config

import (
	"testing"
	"time"
)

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
