package mw

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oarkflow/vayu"
)

func p0mwReq(app *vayu.App, method, path, remote, body string) *vayu.TestResponse {
	req, _ := http.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote
	return app.Test(req)
}

// Importing mw registers the hardener, so Hardened + strong secret
// starts and default-denies; HardenedNoAuth serves without auth.
func TestHardenedViaMWImport(t *testing.T) {
	app := vayu.New(vayu.Config{Hardened: true, AllowPlainHTTP: true,
		AuthSecret: "0123456789abcdef0123456789abcdef", DisableStartupMessage: true})
	app.Get("/", func(c vayu.Ctx) error { return c.SendString("ok") })
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("hardened with mw import must start: %v", err)
	}
	defer app.Shutdown(nil)
	resp := p0mwReq(app, "GET", "/", "127.0.0.1:4000", "")
	if resp.Status == 200 {
		t.Fatalf("default-deny auth must block unauthenticated request, got 200")
	}

	noAuth := vayu.New(vayu.Config{Hardened: true, HardenedNoAuth: true,
		AllowPlainHTTP: true, DisableStartupMessage: true})
	noAuth.Get("/", func(c vayu.Ctx) error { return c.SendString("ok") })
	if err := noAuth.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("HardenedNoAuth must start: %v", err)
	}
	defer noAuth.Shutdown(nil)
	if resp := p0mwReq(noAuth, "GET", "/", "127.0.0.1:4000", ""); resp.Status != 200 {
		t.Fatalf("HardenedNoAuth request: %d %s", resp.Status, resp.Body)
	}
}

// The hardener enforces its MaxBody cap (default 1 MiB).
func TestHardenMaxBodyEnforced(t *testing.T) {
	app := vayu.New(vayu.Config{Hardened: true, HardenedNoAuth: true,
		AllowPlainHTTP: true, DisableStartupMessage: true})
	app.Post("/echo", func(c vayu.Ctx) error { return c.SendString("ok") })
	big := strings.Repeat("x", (1<<20)+1)
	if resp := p0mwReq(app, "POST", "/echo", "127.0.0.1:4000", big); resp.Status != 413 {
		t.Fatalf("body over harden MaxBody: want 413, got %d", resp.Status)
	}
	// Small body passes the cap and reaches the next layer (CSRF
	// rejects the tokenless POST with 403, not 413).
	if resp := p0mwReq(app, "POST", "/echo", "127.0.0.1:4000", "small"); resp.Status != 403 {
		t.Fatalf("small body: want 403 (CSRF), got %d", resp.Status)
	}
}

func TestPprofLoopbackOrAuth(t *testing.T) {
	app := vayu.New(vayu.Config{DisableStartupMessage: true})
	MountPprof(app)
	for _, path := range []string{"/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/goroutine"} {
		if resp := p0mwReq(app, "GET", path, "203.0.113.9:4000", ""); resp.Status != 403 {
			t.Errorf("%s remote: want 403, got %d", path, resp.Status)
		}
		if resp := p0mwReq(app, "GET", path, "127.0.0.1:4000", ""); resp.Status != 200 {
			t.Errorf("%s loopback: want 200, got %d", path, resp.Status)
		}
	}
	open := vayu.New(vayu.Config{DisableStartupMessage: true})
	MountPprofWithOptions(open, PprofAllowRemote(true))
	if resp := p0mwReq(open, "GET", "/debug/pprof/", "203.0.113.9:4000", ""); resp.Status != 200 {
		t.Errorf("pprof AllowRemote: %d", resp.Status)
	}
}

func TestStaticPrecompressedContainment(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	files := map[string]string{
		"app.js":    "plain",
		"app.js.gz": "gzipped",
		".env":      "SECRET=1",
		".env.gz":   "SECRET-GZ",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link2.txt.gz")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	app := vayu.New(vayu.Config{DisableStartupMessage: true})
	StaticPrecompressed(app, "/static", root)

	get := func(path string, gzip bool) *vayu.TestResponse {
		req, _ := http.NewRequest("GET", path, nil)
		req.RemoteAddr = "127.0.0.1:4000"
		if gzip {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		return app.Test(req)
	}
	if resp := get("/static/app.js", true); resp.Status != 200 || string(resp.Body) != "gzipped" {
		t.Errorf("precompressed variant: %d %q", resp.Status, resp.Body)
	}
	if resp := get("/static/app.js", false); resp.Status != 200 || string(resp.Body) != "plain" {
		t.Errorf("plain fallback: %d %q", resp.Status, resp.Body)
	}
	for _, path := range []string{"/static/.env", "/static/link.txt", "/static/../secret.txt"} {
		if resp := get(path, true); resp.Status == 200 {
			t.Errorf("GET %s (gzip): must not serve, got 200 %q", path, resp.Body)
		}
		if resp := get(path, false); resp.Status == 200 {
			t.Errorf("GET %s: must not serve, got 200 %q", path, resp.Body)
		}
	}
	if resp := get("/static/link2.txt", true); resp.Status == 200 {
		t.Errorf("symlinked .gz variant must not serve: %q", resp.Body)
	}
}
