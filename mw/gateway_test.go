package mw

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
)

func TestCoreExtraMiddlewares(t *testing.T) {
	// Decompress gzip
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(`{"hello":"compressed"}`))
	_ = gw.Close()

	dApp := vayu.New()
	dApp.Use(Decompress())
	dApp.Post("/echo", func(c vayu.Ctx) error { return c.SendString(string(c.Body())) })
	dReq, _ := http.NewRequest("POST", "/echo", bytes.NewReader(gzBuf.Bytes()))
	dReq.Header.Set("Content-Encoding", "gzip")
	if resp := dApp.Test(dReq); resp.Status != 200 || resp.String() != `{"hello":"compressed"}` {
		t.Fatalf("Decompress expected 200 body, got %d %q", resp.Status, resp.String())
	}

	// Decompress zip-bomb limit
	dApp2 := vayu.New()
	dApp2.Use(Decompress(DecompressMaxBytes(5)))
	dApp2.Post("/echo", func(c vayu.Ctx) error { return c.SendString(string(c.Body())) })
	dReq2, _ := http.NewRequest("POST", "/echo", bytes.NewReader(gzBuf.Bytes()))
	dReq2.Header.Set("Content-Encoding", "gzip")
	if resp := dApp2.Test(dReq2); resp.Status != 413 {
		t.Fatalf("Decompress limit expected 413, got %d", resp.Status)
	}

	// Proxy
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("up:" + r.URL.Path + ":" + r.Header.Get("X-Forwarded-Host")))
	}))
	defer upstream.Close()
	pApp := vayu.New()
	pApp.Use(Proxy([]string{upstream.URL}, ProxyStripPrefix("/api")))
	pApp.Get("/api/users", func(c vayu.Ctx) error { return nil })
	pReq, _ := http.NewRequest("GET", "/api/users", nil)
	pReq.Host = "edge.example.com"
	if resp := pApp.Test(pReq); resp.Status != 200 || resp.String() != "up:/users:edge.example.com" {
		t.Fatalf("Proxy unexpected response: %d %q", resp.Status, resp.String())
	}

	// WebhookVerify
	body := []byte(`{"event":"paid"}`)
	sig := SignWebhook("sec", body)
	wApp := vayu.New()
	wApp.Use(WebhookVerify("sec"))
	wApp.Post("/wh", func(c vayu.Ctx) error { return c.SendString("ok") })
	wReq, _ := http.NewRequest("POST", "/wh", bytes.NewReader(body))
	wReq.Header.Set("X-Webhook-Signature", sig)
	if resp := wApp.Test(wReq); resp.Status != 200 {
		t.Fatalf("WebhookVerify valid expected 200, got %d", resp.Status)
	}
	wBad, _ := http.NewRequest("POST", "/wh", bytes.NewReader(body))
	wBad.Header.Set("X-Webhook-Signature", "bad")
	if resp := wApp.Test(wBad); resp.Status != 401 {
		t.Fatalf("WebhookVerify bad expected 401, got %d", resp.Status)
	}

	// Tenant + Actor + Policy + RequestHash + RequestDedup + AcceptQuery + Privacy
	app := vayu.New()
	app.Use(
		Privacy(),
		AcceptQuery(),
		Actor(func(c vayu.Ctx) (vayu.Principal, bool) {
			// Tenant comes from the authenticated principal claim;
			// X-Tenant-ID is ignored (Kavach P0).
			return vayu.Principal{ID: "u-1", Roles: []string{"admin"}, Authenticated: true,
				Claims: map[string]any{"tenant": "acme"}}, true
		}),
		Tenant(TenantRequired(true)),
		Policy(func(c vayu.Ctx) (bool, string) {
			return c.Principal().ID == "u-1", "denied"
		}),
		RequestHash(true),
		RequestDedup(time.Minute),
	)
	app.Post("/do", func(c vayu.Ctx) error {
		return c.SendString(c.Locals("tenant").(string) + ":" + c.Get("Accept"))
	})
	req1, _ := http.NewRequest("POST", "/do?_format=json", strings.NewReader("payload"))
	req1.Header.Set("X-Tenant-ID", "acme")
	req1.Header.Set("Sec-GPC", "1")
	resp1 := app.Test(req1)
	if resp1.Status != 200 || resp1.String() != "acme:application/json" {
		t.Fatalf("chain unexpected: %d %q", resp1.Status, resp1.String())
	}
	if len(resp1.Headers["X-Request-Hash"]) == 0 || len(resp1.Headers["Permissions-Policy"]) == 0 {
		t.Fatalf("expected X-Request-Hash & Permissions-Policy headers: %v", resp1.Headers)
	}
	// Duplicate request should be suppressed with 409
	req2, _ := http.NewRequest("POST", "/do?_format=json", strings.NewReader("payload"))
	req2.Header.Set("X-Tenant-ID", "acme")
	if resp2 := app.Test(req2); resp2.Status != 409 {
		t.Fatalf("RequestDedup expected 409, got %d", resp2.Status)
	}
}
