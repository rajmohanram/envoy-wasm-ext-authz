package logger

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestStructuredEntryJSON(t *testing.T) {
	t.Setenv("LOG_FORMAT", "json")
	t.Setenv("LOG_ASYNC", "false")

	l := New("info")
	if !l.IsStructured() {
		t.Fatal("expected structured (json) mode")
	}

	var buf bytes.Buffer
	l.SetOutput(&buf)

	l.Entry(WarnLevel).
		Str("event", "authz_decision").
		Str("decision", "deny").
		Str("path", "/pkg.Svc/Method").
		Dur("duration_ms", 3*time.Millisecond).
		Msg("authz deny")

	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}

	for k, want := range map[string]any{
		"level":    "warn",
		"event":    "authz_decision",
		"decision": "deny",
		"path":     "/pkg.Svc/Method",
		"message":  "authz deny",
	} {
		if got[k] != want {
			t.Errorf("field %q = %v, want %v", k, got[k], want)
		}
	}
	if _, ok := got["duration_ms"]; !ok {
		t.Error("missing duration_ms field")
	}
	if _, ok := got["time"]; !ok {
		t.Error("missing time field")
	}
}

func TestConsoleModeNotStructured(t *testing.T) {
	t.Setenv("LOG_FORMAT", "console")
	l := New("info")
	if l.IsStructured() {
		t.Error("console mode should not be structured")
	}
}
