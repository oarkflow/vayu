package mw

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
)

func runMiddleware(t *testing.T, mw vayu.Middleware, method, path string, headers map[string]string, handler vayu.Handler) (int, string, http.Header) {
	t.Helper()
	app := vayu.New()
	app.Use(mw)
	if handler == nil {
		handler = func(c vayu.Ctx) error { return c.SendString("ok") }
	}
	app.Route(method, path).Then(handler)

	req, _ := http.NewRequest(method, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp := app.Test(req)
	hdr := make(http.Header)
	for k, vs := range resp.Headers {
		for _, v := range vs {
			hdr.Add(k, v)
		}
	}
	return resp.Status, resp.String(), hdr
}

func TestProductionExtraMiddlewares(t *testing.T) {
	// LoadShed: MaxGoroutines=1 should shed immediately
	code, _, hdr := runMiddleware(t, LoadShed(LoadShedMaxGoroutines(1)), "GET", "/shed", nil, nil)
	if code != 503 || hdr.Get("Retry-After") != "1" {
		t.Fatalf("LoadShed expected 503 + Retry-After, got %d %v", code, hdr)
	}

	// EarlyData: rejects POST with Early-Data: 1, allows GET
	code, _, _ = runMiddleware(t, EarlyData(), "POST", "/early", map[string]string{"Early-Data": "1"}, nil)
	if code != 425 {
		t.Fatalf("EarlyData POST expected 425, got %d", code)
	}
	code, _, _ = runMiddleware(t, EarlyData(), "GET", "/early", map[string]string{"Early-Data": "1"}, nil)
	if code != 200 {
		t.Fatalf("EarlyData GET expected 200, got %d", code)
	}

	// ReplayGuard: allows first nonce, rejects duplicate nonce
	rg := ReplayGuard(ReplayGuardWindow(time.Minute))
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	app := vayu.New()
	app.Use(rg)
	app.Post("/replay", func(c vayu.Ctx) error { return c.SendString("ok") })
	req1, _ := http.NewRequest("POST", "/replay", nil)
	req1.Header.Set("X-Nonce", "abc-123")
	req1.Header.Set("X-Timestamp", ts)
	if resp1 := app.Test(req1); resp1.Status != 200 {
		t.Fatalf("ReplayGuard first expected 200, got %d", resp1.Status)
	}
	req2, _ := http.NewRequest("POST", "/replay", nil)
	req2.Header.Set("X-Nonce", "abc-123")
	req2.Header.Set("X-Timestamp", ts)
	if resp2 := app.Test(req2); resp2.Status != 409 {
		t.Fatalf("ReplayGuard duplicate expected 409, got %d", resp2.Status)
	}

	// Conditional ETag
	cApp := vayu.New()
	cApp.Use(Conditional())
	cApp.Get("/etag", func(c vayu.Ctx) error { return c.SendString("hello") })
	cReq1, _ := http.NewRequest("GET", "/etag", nil)
	cResp1 := cApp.Test(cReq1)
	if cResp1.Status != 200 || len(cResp1.Headers["Etag"]) == 0 {
		t.Fatalf("Conditional first expected 200 + ETag, got %d %v", cResp1.Status, cResp1.Headers)
	}
	cReq2, _ := http.NewRequest("GET", "/etag", nil)
	cReq2.Header.Set("If-None-Match", cResp1.Headers["Etag"][0])
	if cResp2 := cApp.Test(cReq2); cResp2.Status != 304 || cResp2.String() != "" {
		t.Fatalf("Conditional expected 304 empty, got %d %q", cResp2.Status, cResp2.String())
	}

	// CorrelationID
	code, _, hdr = runMiddleware(t, CorrelationID(), "GET", "/corr", nil, nil)
	if code != 200 || hdr.Get("X-Correlation-ID") == "" {
		t.Fatalf("CorrelationID expected header, got %d %v", code, hdr)
	}

	// IPReputation
	rep := NewIPReputationStore(2, time.Minute)
	rep.RecordStrike("192.0.2.1", 2)
	if !rep.IsBanned("192.0.2.1") {
		t.Fatal("expected IP to be banned")
	}

	// SlowLog
	var slowCalled bool
	code, _, _ = runMiddleware(t, SlowLog(time.Millisecond, func(method, path string, dur time.Duration) {
		slowCalled = true
	}), "GET", "/slow", nil, func(c vayu.Ctx) error {
		time.Sleep(2 * time.Millisecond)
		return c.SendString("done")
	})
	if code != 200 || !slowCalled {
		t.Fatalf("SlowLog expected callback, code=%d slowCalled=%v", code, slowCalled)
	}

	// RetryBudget
	rb := RetryBudget()
	code, _, _ = runMiddleware(t, rb, "GET", "/rb", nil, nil)
	if code != 200 {
		t.Fatalf("RetryBudget normal expected 200, got %d", code)
	}

	// MountPprof
	pApp := vayu.New()
	MountPprof(pApp)
	pReq, _ := http.NewRequest("GET", "/debug/pprof/", nil)
	pReq.RemoteAddr = "127.0.0.1:4000" // internal surface: loopback-or-auth
	if pResp := pApp.Test(pReq); pResp.Status != 200 || !strings.Contains(pResp.String(), "goroutines:") {
		t.Fatalf("MountPprof expected 200, got %d %q", pResp.Status, pResp.String())
	}
}
