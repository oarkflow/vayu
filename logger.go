package vayu

import (
	"fmt"
	"log"
	"log/slog"
	"os"
	"strings"
)

// Logger is the interchangeable application-level logging interface for vayu.
// *StructuredLogger satisfies this interface natively, as do the slog, stdlib log,
// KVLogger, and noop adapters in this file.
type Logger interface {
	Debug(msg string, fields ...Map)
	Info(msg string, fields ...Map)
	Warn(msg string, fields ...Map)
	Error(msg string, fields ...Map)
}

// KVLogger is a slog-style key-value logger interface (e.g. fh.Logger or third-party wrappers).
type KVLogger interface {
	Printf(format string, args ...any)
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
	Debug(msg string, args ...any)
}

// UseLogger sets an interchangeable Logger on the App.
func (a *App) UseLogger(l Logger) *App {
	a.customLogger = l
	return a
}

// ActiveLogger returns the active interchangeable Logger (defaulting to App.Logger()).
func (a *App) ActiveLogger() Logger {
	if a != nil && a.customLogger != nil {
		return a.customLogger
	}
	return a.Logger()
}

// ---- slog adapter ----

type slogLogger struct {
	l *slog.Logger
}

// NewSlogLogger wraps a *slog.Logger (or creates a default text stderr slog.Logger if nil).
func NewSlogLogger(l *slog.Logger) Logger {
	if l == nil {
		l = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return &slogLogger{l: l}
}

func (s *slogLogger) Debug(msg string, fields ...Map) { s.log(slog.LevelDebug, msg, fields) }
func (s *slogLogger) Info(msg string, fields ...Map)  { s.log(slog.LevelInfo, msg, fields) }
func (s *slogLogger) Warn(msg string, fields ...Map)  { s.log(slog.LevelWarn, msg, fields) }
func (s *slogLogger) Error(msg string, fields ...Map) { s.log(slog.LevelError, msg, fields) }

func (s *slogLogger) log(level slog.Level, msg string, fields []Map) {
	if len(fields) == 0 || len(fields[0]) == 0 {
		s.l.Log(nil, level, msg)
		return
	}
	attrs := make([]slog.Attr, 0, len(fields[0]))
	for k, v := range fields[0] {
		attrs = append(attrs, slog.Any(k, v))
	}
	s.l.LogAttrs(nil, level, msg, attrs...)
}

// ---- stdlib *log.Logger adapter ----

type stdLogAdapter struct {
	l *log.Logger
}

// NewStdLogAdapter adapts a standard library *log.Logger to vayu.Logger.
func NewStdLogAdapter(l *log.Logger) Logger {
	if l == nil {
		l = log.Default()
	}
	return &stdLogAdapter{l: l}
}

func (a *stdLogAdapter) Debug(msg string, fields ...Map) { a.emit("DEBUG", msg, fields) }
func (a *stdLogAdapter) Info(msg string, fields ...Map)  { a.emit("INFO", msg, fields) }
func (a *stdLogAdapter) Warn(msg string, fields ...Map)  { a.emit("WARN", msg, fields) }
func (a *stdLogAdapter) Error(msg string, fields ...Map) { a.emit("ERROR", msg, fields) }

func (a *stdLogAdapter) emit(level, msg string, fields []Map) {
	if len(fields) == 0 || len(fields[0]) == 0 {
		a.l.Printf("[%s] %s", level, msg)
		return
	}
	var b strings.Builder
	b.WriteByte('[')
	b.WriteString(level)
	b.WriteString("] ")
	b.WriteString(msg)
	for k, v := range fields[0] {
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(fmt.Sprint(v))
	}
	a.l.Print(b.String())
}

// ---- KVLogger adapter ----

type kvLoggerAdapter struct {
	kv KVLogger
}

// NewKVLoggerAdapter adapts a slog/fh-style KVLogger to vayu.Logger.
func NewKVLoggerAdapter(kv KVLogger) Logger {
	if kv == nil {
		return NewNoopLogger()
	}
	return &kvLoggerAdapter{kv: kv}
}

func (a *kvLoggerAdapter) Debug(msg string, fields ...Map) {
	a.kv.Debug(msg, mapToKV(fields)...)
}
func (a *kvLoggerAdapter) Info(msg string, fields ...Map) {
	a.kv.Info(msg, mapToKV(fields)...)
}
func (a *kvLoggerAdapter) Warn(msg string, fields ...Map) {
	a.kv.Warn(msg, mapToKV(fields)...)
}
func (a *kvLoggerAdapter) Error(msg string, fields ...Map) {
	a.kv.Error(msg, mapToKV(fields)...)
}

func mapToKV(fields []Map) []any {
	if len(fields) == 0 || len(fields[0]) == 0 {
		return nil
	}
	out := make([]any, 0, len(fields[0])*2)
	for k, v := range fields[0] {
		out = append(out, k, v)
	}
	return out
}

// ---- Noop logger ----

type noopLogger struct{}

var noopLoggerInstance Logger = noopLogger{}

// NewNoopLogger returns a zero-alloc Logger that discards all messages.
func NewNoopLogger() Logger { return noopLoggerInstance }

func (noopLogger) Debug(string, ...Map) {}
func (noopLogger) Info(string, ...Map)  {}
func (noopLogger) Warn(string, ...Map)  {}
func (noopLogger) Error(string, ...Map) {}
