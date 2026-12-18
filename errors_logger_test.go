package vayu

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testKVLogger struct {
	buf bytes.Buffer
}

func (l *testKVLogger) Printf(format string, args ...any) {}
func (l *testKVLogger) Info(msg string, args ...any)      { l.buf.WriteString("INFO:" + msg + "\n") }
func (l *testKVLogger) Warn(msg string, args ...any)      { l.buf.WriteString("WARN:" + msg + "\n") }
func (l *testKVLogger) Error(msg string, args ...any)     { l.buf.WriteString("ERROR:" + msg + "\n") }
func (l *testKVLogger) Debug(msg string, args ...any)     { l.buf.WriteString("DEBUG:" + msg + "\n") }

func TestInterchangeableLogger(t *testing.T) {
	// slog adapter
	var slogBuf bytes.Buffer
	sl := NewSlogLogger(slog.New(slog.NewJSONHandler(&slogBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	app := New().UseLogger(sl)
	app.Use(app.RequestLogger())
	app.Get("/log", func(c Ctx) error {
		app.ActiveLogger().Debug("dbg", Map{"k": "v"})
		return c.SendString("ok")
	})
	req, _ := http.NewRequest("GET", "/log", nil)
	if resp := app.Test(req); resp.Status != 200 {
		t.Fatalf("status = %d", resp.Status)
	}
	if !strings.Contains(slogBuf.String(), `"msg":"dbg"`) || !strings.Contains(slogBuf.String(), `"msg":"request"`) {
		t.Fatalf("slog output missing entries: %s", slogBuf.String())
	}

	// stdlib log adapter
	var stdBuf bytes.Buffer
	stdL := NewStdLogAdapter(log.New(&stdBuf, "", 0))
	stdL.Warn("slow", Map{"ms": 42})
	if !strings.Contains(stdBuf.String(), "[WARN] slow ms=42") {
		t.Fatalf("stdLogAdapter got %q", stdBuf.String())
	}

	// KVLogger adapter
	kv := &testKVLogger{}
	kvL := NewKVLoggerAdapter(kv)
	kvL.Error("boom", Map{"code": 500})
	if !strings.Contains(kv.buf.String(), "ERROR:boom") {
		t.Fatalf("kvLoggerAdapter got %q", kv.buf.String())
	}

	// Noop logger
	noop := NewNoopLogger()
	noop.Info("ignored", Map{"a": 1})

	// Flat JSON & text/logfmt format switcher (no nested "fields" key)
	entry := LogEntry{
		Time:    time.Date(2026, 12, 18, 9, 38, 0, 0, time.UTC),
		Level:   LogInfo,
		Message: "request",
		Fields:  Map{"method": "GET", "path": "/users", "status": 200},
	}
	flatJSON := string(formatLogEntry(entry, "json"))
	if strings.Contains(flatJSON, `"fields"`) || !strings.Contains(flatJSON, `"method":"GET"`) || !strings.Contains(flatJSON, `"msg":"request"`) {
		t.Fatalf("expected flat JSON without nested fields, got %s", flatJSON)
	}
	flatText := string(formatLogEntry(entry, "text"))
	if !strings.Contains(flatText, `level=info msg="request" method="GET" path="/users" status=200`) {
		t.Fatalf("expected flat logfmt/text, got %s", flatText)
	}

	// RequestLoggerLogger custom Logger injection
	kvReq := &testKVLogger{}
	rApp := New()
	rApp.Use(rApp.RequestLogger(RequestLoggerLogger(NewKVLoggerAdapter(kvReq)), RequestLoggerFormat("text")))
	rApp.Get("/ping", func(c Ctx) error { return c.SendString("pong") })
	rReq, _ := http.NewRequest("GET", "/ping", nil)
	if resp := rApp.Test(rReq); resp.Status != 200 {
		t.Fatalf("status = %d", resp.Status)
	}
	if !strings.Contains(kvReq.buf.String(), "INFO:request") {
		t.Fatalf("RequestLoggerLogger expected INFO:request, got %q", kvReq.buf.String())
	}

	// NewStructuredLoggerWithConfig (format, custom time format, writer)
	var outBuf bytes.Buffer
	cfgLogger := NewStructuredLoggerWithConfig(
		WithLogFormat("text"),
		WithLogTimeFormat("2006-01-02"),
		WithLogWriter(&outBuf),
	)
	cfgLogger.Info("boot", Map{"port": 8080})
	if !strings.Contains(outBuf.String(), `level=info msg="boot" port=8080`) {
		t.Fatalf("NewStructuredLoggerWithConfig unexpected output: %q", outBuf.String())
	}
}

func TestErrorFrameworkAndRedaction(t *testing.T) {
	// RedactSecrets
	raw := "auth failed: Bearer secret-tok-123 password=hunter2 token=abc"
	redacted := RedactSecrets(raw)
	if strings.Contains(redacted, "secret-tok-123") || strings.Contains(redacted, "hunter2") || strings.Contains(redacted, "token=abc") {
		t.Fatalf("secrets leaked in %q", redacted)
	}

	// ClassifyError
	if ae := ClassifyError(context.DeadlineExceeded); ae.Status != 504 || !ae.Retryable || ae.Kind != KindTimeout {
		t.Fatalf("DeadlineExceeded classify: %+v", ae)
	}
	if ae := ClassifyError(fs.ErrNotExist); ae.Status != 404 || ae.Kind != KindNotFound {
		t.Fatalf("ErrNotExist classify: %+v", ae)
	}

	// Production mode hides internal 500 details
	prodApp := New().UseLogger(NewNoopLogger()).SetErrorOptions(ErrorOptions{
		Environment: EnvProduction,
		LogInternal: false,
	})
	prodApp.Get("/fail", func(c Ctx) error {
		return NewError("internal", "db password=supersecret failed").
			WithCause(errors.New("dial tcp 10.0.0.5:5432")).
			WithHeader("X-Err-Hint", "retry-later")
	})
	req, _ := http.NewRequest("GET", "/fail", nil)
	req.Header.Set("Accept", "application/problem+json")
	resp := prodApp.Test(req)
	if resp.Status != 500 {
		t.Fatalf("prod status = %d", resp.Status)
	}
	if strings.Contains(resp.String(), "supersecret") || strings.Contains(resp.String(), "10.0.0.5") {
		t.Fatalf("prod leaked internal error details: %s", resp.String())
	}
	if len(resp.Headers["X-Err-Hint"]) == 0 || resp.Headers["X-Err-Hint"][0] != "retry-later" {
		t.Fatalf("expected custom error header, got %v", resp.Headers)
	}

	// Development mode exposes cause + stack + details
	devApp := New().UseLogger(NewNoopLogger()).SetErrorOptions(ErrorOptions{
		Environment:      EnvDevelopment,
		ExposeCauses:     true,
		ExposeStackTrace: true,
		ProblemTypeBase:  "https://errors.example.com",
	})
	devApp.Get("/fail", func(c Ctx) error {
		return NewError("bad_request", "invalid input").
			WithCause(errors.New("missing email")).
			WithDetails(map[string]string{"field": "email"})
	})
	devReq, _ := http.NewRequest("GET", "/fail", nil)
	devReq.Header.Set("Accept", "application/problem+json")
	devResp := devApp.Test(devReq)
	if devResp.Status != 400 || !strings.Contains(devResp.String(), "missing email") || !strings.Contains(devResp.String(), "https://errors.example.com/bad_request") {
		t.Fatalf("dev problem+json unexpected: %d %s", devResp.Status, devResp.String())
	}
}
