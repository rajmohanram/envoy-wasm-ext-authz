package logger

import (
	"os"
	"testing"
)

// TestMain pins the console format as the baseline for this package's tests,
// most of which validate the console formatter. JSON is the production default;
// structured tests override LOG_FORMAT per-test via t.Setenv.
func TestMain(m *testing.M) {
	_ = os.Setenv("LOG_FORMAT", "console")
	os.Exit(m.Run())
}
