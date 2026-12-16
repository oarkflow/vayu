package vayu

import (
	"net/http"
	"strings"
	"testing"
)

func coreGet(path string, headers map[string]string) *http.Request {
	req, _ := http.NewRequest("GET", path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func TestIdempotencyCustomHeaderAndSkip(t *testing.T) {
	calls := 0
	app := New()
	app.Use(Idempotency(IdempotencyHeader("X-Idem"), IdempotencyReplayHeader("X-Replayed"),
		IdempotencyExemptMethods([]string{"GET", "HEAD"})))
	app.Post("/", func(c Ctx) error { calls++; return c.JSONMap(Map{"n": calls}) })
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest("POST", "/", nil)
		req.Header.Set("X-Idem", "k1")
		resp := app.Test(req)
		if i == 1 && resp.Headers["X-Replayed"] == nil {
			t.Fatalf("replay header missing: %v", resp.Headers)
		}
	}
	if calls != 1 {
		t.Fatalf("idempotency custom header: calls=%d", calls)
	}
	// Disabled: handler runs every time.
	calls = 0
	app2 := New()
	app2.Use(Idempotency(IdempotencyEnabled(false)))
	app2.Post("/", func(c Ctx) error { calls++; return c.SendString("ok") })
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest("POST", "/", nil)
		req.Header.Set("Idempotency-Key", "k1")
		app2.Test(req)
	}
	if calls != 2 {
		t.Fatalf("idempotency disabled: calls=%d", calls)
	}
	// Skip predicate.
	calls = 0
	app3 := New()
	app3.Use(Idempotency(IdempotencySkip(func(c Ctx) bool { return true })))
	app3.Post("/", func(c Ctx) error { calls++; return c.SendString("ok") })
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest("POST", "/", nil)
		req.Header.Set("Idempotency-Key", "k1")
		app3.Test(req)
	}
	if calls != 2 {
		t.Fatalf("idempotency skipped: calls=%d", calls)
	}
}

func TestCoreMiddlewareSkipEnabledAndHeaders(t *testing.T) {
	// SpanTracing custom header + disabled.
	app := New()
	app.Use(app.SpanTracingMiddleware(SpanTracingMiddlewareHeader("X-My-Trace")))
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	resp := app.Test(coreGet("/", nil))
	if resp.Headers["X-My-Trace"] == nil {
		t.Fatalf("span tracing custom header: %v", resp.Headers)
	}
	app2 := New()
	app2.Use(app2.SpanTracingMiddleware(SpanTracingMiddlewareEnabled(false)))
	app2.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if resp := app2.Test(coreGet("/", nil)); resp.Headers["X-Trace-Id"] != nil {
		t.Fatalf("span tracing disabled still set header: %v", resp.Headers)
	}
	// Prometheus custom metric names + skip paths.
	app3 := New()
	app3.Use(app3.PrometheusMiddleware(PrometheusMiddlewareRequestsMetric("my_reqs"),
		PrometheusMiddlewareSkipPaths([]string{"/skip"})))
	app3.Get("/", func(c Ctx) error { return c.SendString("ok") })
	app3.Get("/skip", func(c Ctx) error { return c.SendString("ok") })
	app3.Test(coreGet("/", nil))
	app3.Test(coreGet("/skip", nil))
	if got := app3.Metrics().Counter("my_reqs", Map{"method": "GET", "status": "200"}).Load(); got != 1 {
		t.Fatalf("prometheus custom metric: %d", got)
	}
	// Tracing custom response header.
	app4 := New()
	app4.SetTracer(func(span Span) {})
	app4.Use(app4.TracingMiddleware(TracingMiddlewareResponseHeader("X-Trace-Out")))
	app4.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if resp := app4.Test(coreGet("/", nil)); resp.Headers["X-Trace-Out"] == nil {
		t.Fatalf("tracing custom header: %v", resp.Headers)
	}
	// Metrics/RequestLogger disabled still serve.
	app5 := New()
	app5.Use(app5.MetricsMiddleware(MetricsMiddlewareEnabled(false)),
		app5.RequestLogger(RequestLoggerEnabled(false)))
	app5.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if resp := app5.Test(coreGet("/", nil)); resp.Status != 200 {
		t.Fatalf("core disabled middlewares: %d", resp.Status)
	}
	// Sessions options + disabled (no cookie when disabled).
	app6 := New()
	app6.Use(app6.Sessions(SessionConfig{}, SessionCookieName("my_sess")))
	app6.Get("/", func(c Ctx) error { return c.SendString("ok") })
	resp = app6.Test(coreGet("/", nil))
	cookie := ""
	if v := resp.Headers["Set-Cookie"]; len(v) > 0 {
		cookie = v[0]
	}
	if !strings.Contains(cookie, "my_sess=") {
		t.Fatalf("session custom cookie: %q", cookie)
	}
	app7 := New()
	app7.Use(app7.Sessions(SessionConfig{}, SessionEnabled(false)))
	app7.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if resp := app7.Test(coreGet("/", nil)); resp.Headers["Set-Cookie"] != nil {
		t.Fatalf("session disabled set cookie: %v", resp.Headers)
	}
	// WasmTransform disabled bypasses even with nil-ish module memory:
	// construct via options only check skipped path doesn't touch module.
	app8 := New()
	app8.Use(WasmTransform(&WasmModule{memory: make([]byte, 8)}, nil, "transform",
		WasmTransformEnabled(false), WasmTransformMemoryOffset(2048),
		WasmTransformTooLargeMessage("too big")))
	app8.Post("/", func(c Ctx) error { return c.SendString("ok") })
	req, _ := http.NewRequest("POST", "/", strings.NewReader("hello"))
	if resp := app8.Test(req); resp.Status != 200 {
		t.Fatalf("wasm disabled: %d %q", resp.Status, resp.String())
	}
	// WasmTransform active with tiny memory: custom message/status.
	app9 := New()
	app9.Use(WasmTransform(&WasmModule{memory: make([]byte, 8)}, nil, "transform",
		WasmTransformTooLargeMessage("too big"), WasmTransformTooLargeStatus(499)))
	app9.Post("/", func(c Ctx) error { return c.SendString("ok") })
	req, _ = http.NewRequest("POST", "/", strings.NewReader("hello"))
	if resp := app9.Test(req); resp.Status != 499 || !strings.Contains(resp.String(), "too big") {
		t.Fatalf("wasm custom too-large: %d %q", resp.Status, resp.String())
	}
	if Version == "" {
		t.Fatalf("Version = %s", Version)
	}
}
