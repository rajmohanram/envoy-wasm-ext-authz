// Package logger provides structured logging with configurable log levels and async support.
//
// Features:
//   - Four log levels: DEBUG, INFO, WARN, ERROR
//   - Async logging via lock-free ring buffer (diode) for high-throughput scenarios
//   - Sync logging for development and testing
//   - Conditional logging to minimize overhead when log level filters messages
//   - Graceful log flushing on shutdown
//
// Environment Variables:
//   - LOG_FORMAT: "json" (structured) or "console" (text) - default: json
//   - LOG_ASYNC: Enable async logging (default: true)
//   - LOG_BUFFER_SIZE: Async buffer size 100-10000 (default: 5000)
//   - LOG_DROP_ON_OVERFLOW: Drop oldest logs when buffer full (default: true)
//
// The async mode uses zerolog's diode writer for non-blocking writes.
// Always call Close() before application exit to flush buffered logs.
//
// Example:
//
//	log := logger.New("info")
//	defer log.Close()
//	log.Info("Service starting on port %d", 8080)
package logger

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/diode"
)

// LogLevel represents the logging level
type LogLevel int

const (
	DebugLevel LogLevel = iota
	InfoLevel
	WarnLevel
	ErrorLevel
)

// Logger provides structured logging with configurable levels and async support.
// It wraps zerolog for efficient, structured logging with minimal allocations.
type Logger struct {
	// level is the minimum level to log, stored atomically so it can be
	// hot-swapped at runtime (SetLevel). The underlying zerolog logger is kept
	// permissive (Debug) and ALL level gating is done in this wrapper — both the
	// printf methods and Entry — so a level change takes effect immediately on
	// every path without rebuilding the zerolog logger.
	level        atomic.Int32   // LogLevel; minimum level to log (messages below are discarded)
	logger       zerolog.Logger // Underlying zerolog instance (permissive; wrapper gates)
	diodeWriter  io.WriteCloser // Async ring buffer writer (nil in sync mode)
	asyncEnabled bool           // Whether async logging is active
	structured   bool           // JSON output (LOG_FORMAT=json) — enables field-level entries
}

// New creates a new logger with the specified level string.
//
// Valid level strings: "debug", "info", "warn", "warning", "error" (case-insensitive)
// Invalid levels default to "info".
//
// Always defer Close() after creating a logger to ensure buffered logs are flushed:
//
//	log := logger.New(logger.Options{Level: "info"})
//	defer log.Close()

// Options configures the logger. Sourced from the service config (which layers
// defaults < YAML file < env); tests typically pass only Level (sync mode).
type Options struct {
	Level          string // debug | info | warn | error (case-insensitive)
	Format         string // json (default) | console
	Async          bool   // async (non-blocking) logging via a lock-free ring buffer
	BufferSize     int    // ring-buffer size, clamped to [100, 10000] (<=0 → 5000)
	DropOnOverflow bool   // drop oldest vs block when the async buffer is full
}

// New creates a logger from opts.
func New(opts Options) *Logger {
	level := parseLevel(opts.Level)

	asyncEnabled := opts.Async
	bufferSize := opts.BufferSize
	dropOnOverflow := opts.DropOnOverflow

	// Clamp buffer size to reasonable bounds (0/unset → 5000 default).
	if bufferSize <= 0 {
		bufferSize = 5000
	}
	if bufferSize < 100 {
		bufferSize = 100
	}
	if bufferSize > 10000 {
		bufferSize = 10000
	}

	// Output format: "json" (default) for structured machine-parseable logs,
	// "console" for human-readable text.
	format := strings.ToLower(opts.Format)
	if format == "" {
		format = "json"
	}

	// dest is where formatted log events are written. In json mode zerolog emits
	// JSON directly to stdout; in console mode it is reformatted to text first.
	var dest io.Writer = os.Stdout
	if format != "json" {
		dest = createConsoleWriter(os.Stdout)
	}

	var writer io.Writer
	var diodeWriter io.WriteCloser

	if asyncEnabled {
		// Create diode writer (lock-free ring buffer) in front of dest.
		if dropOnOverflow {
			// Drop oldest logs when buffer is full (recommended for production)
			diodeWriter = diode.NewWriter(dest, bufferSize, 0, func(missed int) {
				fmt.Fprintf(os.Stderr, "Logger dropped %d messages due to full buffer\n", missed)
			})
		} else {
			// Block when buffer is full (not recommended - can cause backpressure)
			diodeWriter = diode.NewWriter(dest, bufferSize, 10*time.Millisecond, func(missed int) {
				// Should never be called in blocking mode
			})
		}
		writer = diodeWriter
	} else {
		// Sync mode - direct output
		writer = dest
		diodeWriter = nil
	}

	// Create zerolog logger. Keep it permissive (Debug) — the wrapper does all
	// level gating via the atomic `level` field, so SetLevel takes effect without
	// rebuilding this logger.
	zlogger := zerolog.New(writer).With().Timestamp().Logger().Level(zerolog.DebugLevel)

	l := &Logger{
		logger:       zlogger,
		diodeWriter:  diodeWriter,
		asyncEnabled: asyncEnabled,
		structured:   format == "json",
	}
	l.level.Store(int32(level)) //nolint:gosec // G115: LogLevel is a small enum (0–3); no overflow.
	return l
}

// enabled reports whether messages at the given level should be emitted under
// the current (atomically-loaded) minimum level.
func (l *Logger) enabled(level LogLevel) bool {
	return LogLevel(l.level.Load()) <= level
}

// SetLevel hot-swaps the minimum log level. Safe to call concurrently with
// logging; takes effect immediately on every path.
func (l *Logger) SetLevel(level LogLevel) {
	l.level.Store(int32(level)) //nolint:gosec // G115: LogLevel is a small enum (0–3); no overflow.
}

// SetLevelString hot-swaps the minimum log level from a level string
// (debug|info|warn|error, case-insensitive; unknown → info).
func (l *Logger) SetLevelString(level string) {
	l.SetLevel(parseLevel(level))
}

// Level returns the current minimum log level.
func (l *Logger) Level() LogLevel {
	return LogLevel(l.level.Load())
}

// Close flushes any buffered logs and closes the async writer
// MUST be called before application exit to prevent log loss
// It is safe to call Close() multiple times
func (l *Logger) Close() error {
	if l.diodeWriter != nil {
		err := l.diodeWriter.Close()
		l.diodeWriter = nil // Prevent double close
		return err
	}
	return nil
}

// parseLevel converts string to LogLevel
func parseLevel(level string) LogLevel {
	switch strings.ToLower(level) {
	case "debug":
		return DebugLevel
	case "info":
		return InfoLevel
	case "warn", "warning":
		return WarnLevel
	case "error":
		return ErrorLevel
	default:
		return InfoLevel
	}
}

// createConsoleWriter creates a zerolog console writer with standard formatting
func createConsoleWriter(out io.Writer) zerolog.ConsoleWriter {
	return zerolog.ConsoleWriter{
		Out:        out,
		TimeFormat: "2006/01/02 15:04:05.000000",
		NoColor:    true, // Disable colors for production logs
		FormatLevel: func(i interface{}) string {
			if ll, ok := i.(string); ok {
				switch ll {
				case "debug":
					return "[DEBUG]"
				case "info":
					return "[INFO] "
				case "warn":
					return "[WARN] "
				case "error":
					return "[ERROR]"
				default:
					return "[" + strings.ToUpper(ll) + "]"
				}
			}
			return ""
		},
		FormatMessage: func(i interface{}) string {
			return fmt.Sprintf("%s", i)
		},
		FormatFieldName: func(i interface{}) string {
			return ""
		},
		FormatFieldValue: func(i interface{}) string {
			return ""
		},
	}
}

// Debug logs a debug message
func (l *Logger) Debug(format string, v ...any) {
	if l.enabled(DebugLevel) {
		msg := fmt.Sprintf(format, v...)
		l.logger.Debug().Msg(msg)
	}
}

// IsDebugEnabled returns true if debug logging is enabled
func (l *Logger) IsDebugEnabled() bool {
	return l.enabled(DebugLevel)
}

// Info logs an info message
func (l *Logger) Info(format string, v ...any) {
	if l.enabled(InfoLevel) {
		msg := fmt.Sprintf(format, v...)
		l.logger.Info().Msg(msg)
	}
}

// Warn logs a warning message
func (l *Logger) Warn(format string, v ...any) {
	if l.enabled(WarnLevel) {
		msg := fmt.Sprintf(format, v...)
		l.logger.Warn().Msg(msg)
	}
}

// Error logs an error message
func (l *Logger) Error(format string, v ...any) {
	if l.enabled(ErrorLevel) {
		msg := fmt.Sprintf(format, v...)
		l.logger.Error().Msg(msg)
	}
}

// Fatal logs an error and exits
func (l *Logger) Fatal(format string, v ...any) {
	msg := fmt.Sprintf(format, v...)
	l.logger.Fatal().Msg(msg)
}

// IsStructured reports whether JSON structured output is enabled (LOG_FORMAT=json).
// Callers can use it to emit field-level entries via Entry() in json mode and
// fall back to human-readable printf logging in console mode.
func (l *Logger) IsStructured() bool {
	return l.structured
}

// Entry is a structured log entry builder backed by zerolog. Field methods are
// safe no-ops on a level-filtered event, so building is cheap when suppressed.
type Entry struct {
	event *zerolog.Event
}

// Entry begins a structured log entry at the given level. Attach fields with
// Str/Int/Dur and finish with Msg. Intended for json mode (see IsStructured);
// in console mode the writer renders only the message.
//
// Gating is done here (the underlying zerolog logger is permissive): below the
// current level a nil zerolog event is returned, whose Str/Int/Dur/Msg are
// safe no-ops — so a hot-swapped level filters structured entries too.
func (l *Logger) Entry(level LogLevel) *Entry {
	if !l.enabled(level) {
		return &Entry{event: nil}
	}
	var e *zerolog.Event
	switch level {
	case DebugLevel:
		e = l.logger.Debug()
	case WarnLevel:
		e = l.logger.Warn()
	case ErrorLevel:
		e = l.logger.Error()
	default:
		e = l.logger.Info()
	}
	return &Entry{event: e}
}

// Str adds a string field.
func (e *Entry) Str(key, val string) *Entry {
	e.event = e.event.Str(key, val)
	return e
}

// Int adds an integer field.
func (e *Entry) Int(key string, val int) *Entry {
	e.event = e.event.Int(key, val)
	return e
}

// Dur adds a duration field (rendered in milliseconds by default).
func (e *Entry) Dur(key string, d time.Duration) *Entry {
	e.event = e.event.Dur(key, d)
	return e
}

// Msg emits the entry with the given message.
func (e *Entry) Msg(msg string) {
	e.event.Msg(msg)
}

// SetOutput sets the output destination for the logger.
// It honors the configured format (json vs console) and disables async mode.
// Used primarily for testing.
func (l *Logger) SetOutput(w io.Writer) {
	// In json mode write raw JSON; otherwise reformat to console text.
	dest := w
	if !l.structured {
		dest = createConsoleWriter(w)
	}

	// Keep the zerolog logger permissive; the wrapper's atomic level gates
	// emission (preserved across the output swap).
	l.logger = zerolog.New(dest).With().Timestamp().Logger().Level(zerolog.DebugLevel)

	// Close any existing diode writer
	if l.diodeWriter != nil {
		_ = l.diodeWriter.Close() // Ignore error on close during output redirection
		l.diodeWriter = nil
	}
	l.asyncEnabled = false
}
