package logger

import (
	"bytes"
	"strings"
	"testing"
)

// TestSetLevelHotSwap verifies the minimum level can be changed at runtime and
// takes effect immediately on both the printf and structured (Entry) paths.
func TestSetLevelHotSwap(t *testing.T) {
	t.Setenv("LOG_ASYNC", "false")
	log := New(Options{Level: "warn", Format: "json"})
	defer func() { _ = log.Close() }()

	buf := &bytes.Buffer{}
	log.SetOutput(buf)

	// At warn, Info (printf) and an Info Entry are both suppressed.
	log.Info("suppressed-info")
	log.Entry(InfoLevel).Str("k", "v").Msg("suppressed-entry")
	if buf.Len() != 0 {
		t.Fatalf("expected no output at warn level, got: %s", buf.String())
	}

	// Lower the level to debug at runtime.
	log.SetLevelString("debug")
	if log.Level() != DebugLevel {
		t.Fatalf("Level() = %v, want DebugLevel", log.Level())
	}

	log.Info("now-info")
	log.Entry(DebugLevel).Str("k", "v").Msg("now-entry")
	out := buf.String()
	if !strings.Contains(out, "now-info") || !strings.Contains(out, "now-entry") {
		t.Errorf("expected info+entry after lowering level, got: %s", out)
	}

	// Raise it back to error: warn is now suppressed.
	buf.Reset()
	log.SetLevel(ErrorLevel)
	log.Warn("suppressed-warn")
	if buf.Len() != 0 {
		t.Errorf("expected warn suppressed at error level, got: %s", buf.String())
	}
}
