package utils

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ParseDuration parses a Go duration string (e.g. "10s", "500ms", "1m"). A bare
// number with no unit is interpreted as seconds, so existing env values like
// WAF_TIMEOUT=5 keep working. An empty string returns the zero duration with no
// error so callers can treat "unset" as "use default".
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d < 0 {
			return 0, fmt.Errorf("invalid duration %q: must not be negative", s)
		}
		return d, nil
	}
	// Bare number → seconds (backward compatibility with the int-seconds env vars).
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if f < 0 {
			return 0, fmt.Errorf("invalid duration %q: must not be negative", s)
		}
		return time.Duration(f * float64(time.Second)), nil
	}
	return 0, fmt.Errorf("invalid duration %q: want e.g. \"10s\", \"500ms\", or a number of seconds", s)
}

// byteUnits maps a (case-insensitive) size suffix to its multiplier. Both IEC
// (KiB/MiB/GiB, 1024-based) and SI (KB/MB/GB, 1000-based) suffixes are accepted;
// a bare number (or "B") is raw bytes.
var byteUnits = []struct {
	suffix string
	mult   int64
}{
	{"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10},
	{"GB", 1_000_000_000}, {"MB", 1_000_000}, {"KB", 1_000},
	{"B", 1},
}

// ParseBytes parses a human-readable byte size ("1MiB", "4MiB", "512KB") or a
// raw byte count ("1048576"). An empty string returns 0 with no error ("unset").
// "0" (or "0MiB") is valid and means zero/unlimited per the caller's semantics.
func ParseBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	upper := strings.ToUpper(s)
	for _, u := range byteUnits {
		if strings.HasSuffix(upper, u.suffix) {
			num := strings.TrimSpace(upper[:len(upper)-len(u.suffix)])
			v, err := strconv.ParseFloat(num, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid size %q: %w", s, err)
			}
			if v < 0 {
				return 0, fmt.Errorf("invalid size %q: must not be negative", s)
			}
			return int64(v * float64(u.mult)), nil
		}
	}
	// No recognized suffix → raw byte count.
	v, err := strconv.ParseInt(upper, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q: want a number with an optional unit (B/KiB/MiB/GiB/KB/MB/GB)", s)
	}
	if v < 0 {
		return 0, fmt.Errorf("invalid size %q: must not be negative", s)
	}
	return v, nil
}

// GetDuration reads a duration env var (Go duration string) with a default
// fallback. An unset variable returns the default with no error; a variable that
// is SET but unparseable (or negative) returns an error so the misconfiguration
// fails startup rather than being silently ignored.
func GetDuration(key string, defaultVal time.Duration) (time.Duration, error) {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal, nil
	}
	d, err := ParseDuration(val)
	if err != nil {
		return defaultVal, fmt.Errorf("invalid %s: %w", key, err)
	}
	return d, nil
}

// GetBytes reads a byte-size env var (human-readable or raw) with a default
// fallback. An unset variable returns the default with no error; a variable that
// is SET but unparseable returns an error so the misconfiguration fails startup.
func GetBytes(key string, defaultVal int64) (int64, error) {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal, nil
	}
	b, err := ParseBytes(val)
	if err != nil {
		return defaultVal, fmt.Errorf("invalid %s: %w", key, err)
	}
	return b, nil
}
