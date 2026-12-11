package logger

import (
	"os"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

var log zerolog.Logger

func init() {
	level := parseLevel(os.Getenv("LOG_LEVEL"))

	output := zerolog.ConsoleWriter{
		Out:        os.Stderr,
		TimeFormat: time.RFC3339,
	}

	log = zerolog.New(output).Level(level).With().Timestamp().Logger()
}

// parseLevel maps a LOG_LEVEL value (case-insensitive, surrounding whitespace
// ignored) to a zerolog level. An empty or unrecognized value falls back to
// InfoLevel.
func parseLevel(raw string) zerolog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "trace":
		return zerolog.TraceLevel
	case "debug":
		return zerolog.DebugLevel
	case "info":
		return zerolog.InfoLevel
	case "warn", "warning":
		return zerolog.WarnLevel
	case "error":
		return zerolog.ErrorLevel
	case "fatal":
		return zerolog.FatalLevel
	default:
		return zerolog.InfoLevel
	}
}

// Get returns the global logger instance.
func Get() *zerolog.Logger {
	return &log
}

// Debug logs a debug-level message.
func Debug() *zerolog.Event {
	return log.Debug()
}

// Info logs an info-level message.
func Info() *zerolog.Event {
	return log.Info()
}

// Warn logs a warn-level message.
func Warn() *zerolog.Event {
	return log.Warn()
}

// Error logs an error-level message.
func Error() *zerolog.Event {
	return log.Error()
}

// Fatal logs a fatal-level message and exits.
func Fatal() *zerolog.Event {
	return log.Fatal()
}

// With returns a context logger with the given fields pre-set.
func With() zerolog.Context {
	return log.With()
}
