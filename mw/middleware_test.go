package mw

import (
	"net/http"
	"strings"
	"testing"

	"github.com/oarkflow/vayu"
)

func TestMiddlewareAndAdmin(t *testing.T) {
	app := vayu.New()
	app.Use(Recover(), CORS(), RequestID())
	app.Get("/panic", func(c vayu.Ctx) error { panic("boom") })
	app.Route("GET", "/private").Use(AuthBearer("tok")).Then(func(c vayu.Ctx) error {
		return c.SendString("secret")
	})
	app.MountAdmin("/admin")
	app.MountOpenAPI("/openapi.json", "Test", "1")
	req, _ := http.NewRequest("GET", "/panic", nil)
	if resp := app.Test(req); resp.Status != 500 {
		t.Fatalf("recover: %d", resp.Status)
	}
	req, _ = http.NewRequest("GET", "/private", nil)
	if resp := app.Test(req); resp.Status != 401 {
		t.Fatalf("auth: %d", resp.Status)
	}
	req, _ = http.NewRequest("GET", "/private", nil)
	req.Header.Set("Authorization", "Bearer tok")
	if resp := app.Test(req); resp.Status != 200 || resp.String() != "secret" {
		t.Fatalf("auth ok: %d %q", resp.Status, resp.String())
	}
	req, _ = http.NewRequest("GET", "/openapi.json", nil)
	req.RemoteAddr = "127.0.0.1:4000" // internal surface: loopback-or-auth
	if resp := app.Test(req); resp.Status != 200 || !strings.Contains(resp.String(), "openapi") {
		t.Fatalf("openapi: %d", resp.Status)
	}
}

func TestMiddlewareOptions(t *testing.T) {
	app := vayu.New()
	app.Use(RequestID(RequestIDHeader("X-Trace-Id"), RequestIDGenerator(func() string { return "fixed-id" })))
	app.Use(CSRF(CSRFCookieName("my_csrf"), CSRFHeaderName("X-CSRF"), CSRFFormField("_token")))
	app.Get("/", func(c vayu.Ctx) error { return c.SendString("ok") })
	app.Post("/submit", func(c vayu.Ctx) error { return c.SendString("done") })

	req, _ := http.NewRequest("GET", "/", nil)
	resp := app.Test(req)
	if resp.Headers["X-Trace-Id"][0] != "fixed-id" {
		t.Fatalf("request id header: %q", resp.Headers["X-Trace-Id"][0])
	}
	cookie := strings.Join(resp.Headers["Set-Cookie"], ";")
	if !strings.Contains(cookie, "my_csrf=") {
		t.Fatalf("csrf cookie name: %q", cookie)
	}
	token := strings.Split(strings.Split(cookie, "my_csrf=")[1], ";")[0]
	req, _ = http.NewRequest("POST", "/submit", nil)
	req.Header.Set("Cookie", "my_csrf="+token)
	req.Header.Set("X-CSRF", token)
	if resp := app.Test(req); resp.Status != 200 {
		t.Fatalf("csrf custom header: %d", resp.Status)
	}
}
