package vayu

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const p0Secret = "0123456789abcdef0123456789abcdef" // 32 bytes

func withHardener(t *testing.T, fn func(a *App, secret string)) {
	t.Helper()
	prev := hardenerFn
	hardenerFn = fn
	t.Cleanup(func() { hardenerFn = prev })
}

func TestHardenedWithoutHardenerRefusesStart(t *testing.T) {
	withHardener(t, nil) // mw not imported
	app := New(Config{Hardened: true, AuthSecret: p0Secret, AllowPlainHTTP: true,
		DisableStartupMessage: true})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	err := app.Start("127.0.0.1:0")
	if err == nil || !strings.Contains(err.Error(), "no hardener is registered") {
		t.Fatalf("hardened without mw hardener must refuse start, got %v", err)
	}
}

func TestHardenedShortSecretRefusesStart(t *testing.T) {
	withHardener(t, func(a *App, secret string) {})
	for _, secret := range []string{"", "short", p0Secret[:31]} {
		app := New(Config{Hardened: true, AuthSecret: secret, AllowPlainHTTP: true,
			DisableStartupMessage: true})
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
		if err := app.Start("127.0.0.1:0"); err == nil ||
			!strings.Contains(err.Error(), "at least 32 bytes") {
			t.Fatalf("secret %q: want refusal, got %v", secret, err)
		}
	}
}

func TestHardenedNoAuthAndStrongSecretStart(t *testing.T) {
	withHardener(t, func(a *App, secret string) {})
	for _, cfg := range []Config{
		{Hardened: true, AuthSecret: p0Secret, AllowPlainHTTP: true, DisableStartupMessage: true},
		{Hardened: true, HardenedNoAuth: true, AllowPlainHTTP: true, DisableStartupMessage: true},
	} {
		app := New(cfg)
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
		if err := app.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("cfg %+v: want start, got %v", cfg, err)
		}
		_ = app.Shutdown(context.Background())
	}
}

func TestHardenedPlainHTTPNeedsAcknowledgement(t *testing.T) {
	withHardener(t, func(a *App, secret string) {})
	app := New(Config{Hardened: true, AuthSecret: p0Secret, DisableStartupMessage: true})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if err := app.Start("127.0.0.1:0"); err == nil ||
		!strings.Contains(err.Error(), "plain HTTP") {
		t.Fatalf("plain HTTP under Hardened must refuse, got %v", err)
	}
	// Non-hardened plain HTTP is unchanged (backward compatible).
	plain := New(Config{DisableStartupMessage: true})
	plain.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if err := plain.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("plain app: %v", err)
	}
	_ = plain.Shutdown(context.Background())
}

func TestLateUseHardenedRefusesPlainWarns(t *testing.T) {
	withHardener(t, func(a *App, secret string) {})
	app := New(Config{Hardened: true, AuthSecret: p0Secret, AllowPlainHTTP: true,
		DisableStartupMessage: true})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	app.Use(func(next Handler) Handler { return next })
	if err := app.Start("127.0.0.1:0"); err == nil ||
		!strings.Contains(err.Error(), "after routes were registered") {
		t.Fatalf("late Use under Hardened must refuse, got %v", err)
	}
	if !app.SecurityReport().LateUse {
		t.Fatal("SecurityReport must flag late Use")
	}

	plain := New(Config{DisableStartupMessage: true})
	plain.Get("/", func(c Ctx) error { return c.SendString("ok") })
	plain.Use(func(next Handler) Handler { return next })
	if err := plain.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("plain late Use stays backward compatible: %v", err)
	}
	_ = plain.Shutdown(context.Background())
	if len(plain.SecurityReport().Warnings) == 0 {
		t.Fatal("plain late Use must warn in SecurityReport")
	}
}

func TestSecurityReportNoSecretLeak(t *testing.T) {
	withHardener(t, func(a *App, secret string) {})
	app := New(Config{Hardened: true, AuthSecret: p0Secret, HardenedNoAuth: true,
		AllowPlainHTTP: true, DisableStartupMessage: true})
	app.MountMetrics("/metrics")
	r := app.SecurityReport()
	if !r.Hardened || !r.HardenerRegistered || !r.AuthSecretStrong || !r.NoAuth {
		t.Fatalf("report: %+v", r)
	}
	if strings.Contains(r.String(), p0Secret) {
		t.Fatal("report leaks the auth secret")
	}
	if !strings.Contains(r.String(), "metrics") || len(r.Warnings) == 0 {
		t.Fatalf("report must list surfaces and NoAuth warning: %s", r)
	}
}

func p0Req(app *App, method, path, remote, body string) *TestResponse {
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = remote
	return app.Test(req)
}

func TestInternalSurfacesLoopbackOrAuth(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.GraphQLField("hello", func(c Ctx, args Map) (any, error) { return "world", nil })
	app.MountMetrics("/metrics")
	app.MountPrometheus("/prom")
	app.MountOpenAPI("/openapi.json", "T", "1")
	app.MountSwaggerUI() // /openapi.json already taken; /docs is the check
	app.MountManifest()
	app.MountGraphQL("/graphql")

	surfaces := []struct{ method, path, body string }{
		{"GET", "/metrics", ""},
		{"GET", "/prom", ""},
		{"GET", "/openapi.json", ""},
		{"GET", "/docs", ""},
		{"GET", "/.well-known/vayu", ""},
		{"POST", "/graphql", `{"query":"{ hello }"}`},
	}
	for _, s := range surfaces {
		if resp := p0Req(app, s.method, s.path, "203.0.113.9:4000", s.body); resp.Status != 403 {
			t.Errorf("%s %s from remote: want 403, got %d", s.method, s.path, resp.Status)
		}
		if resp := p0Req(app, s.method, s.path, "127.0.0.1:4000", s.body); resp.Status != 200 {
			t.Errorf("%s %s from loopback: want 200, got %d (%s)", s.method, s.path, resp.Status, resp.Body)
		}
		if resp := p0Req(app, s.method, s.path, "[::1]:4000", s.body); resp.Status != 200 {
			t.Errorf("%s %s from ::1: want 200, got %d", s.method, s.path, resp.Status)
		}
	}
	// Swagger docs must not pull a CDN.
	if body := string(p0Req(app, "GET", "/docs", "127.0.0.1:4000", "").Body); strings.Contains(body, "unpkg") ||
		strings.Contains(body, "https://") {
		t.Errorf("docs page references external CDN: %s", body)
	}
}

func TestInternalSurfaceAllowRemoteAndAuth(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.MountMetrics("/open-metrics", InternalAllowRemote(true))
	auth := func(next Handler) Handler {
		return func(c Ctx) error {
			if c.Get("X-Token") != "tok" {
				return Err(401, "unauthorized")
			}
			return next(c)
		}
	}
	app.MountMetrics("/auth-metrics", InternalAuth(auth))
	if resp := p0Req(app, "GET", "/open-metrics", "203.0.113.9:4000", ""); resp.Status != 200 {
		t.Errorf("AllowRemote metrics: %d", resp.Status)
	}
	if resp := p0Req(app, "GET", "/auth-metrics", "203.0.113.9:4000", ""); resp.Status != 401 {
		t.Errorf("auth metrics without token: %d", resp.Status)
	}
	req := httptest.NewRequest("GET", "/auth-metrics", nil)
	req.RemoteAddr = "203.0.113.9:4000"
	req.Header.Set("X-Token", "tok")
	if resp := app.Test(req); resp.Status != 200 {
		t.Errorf("auth metrics with token: %d", resp.Status)
	}
	// Auth applies to loopback too (no silent bypass).
	if resp := p0Req(app, "GET", "/auth-metrics", "127.0.0.1:4000", ""); resp.Status != 401 {
		t.Errorf("auth metrics loopback without token: %d", resp.Status)
	}
}

func TestStaticTraversalDotfileSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("SECRET=1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	app := New(Config{DisableStartupMessage: true})
	app.Static("/static", root)
	for path, want := range map[string]int{
		"/static/ok.txt":         200,
		"/static/.env":           404,
		"/static/link.txt":       404, // symlink escape refused by OpenRoot
		"/static/../secret.txt":  404,
		"/static/%2e%2e/.env":    404,
		"/static/sub/../../.env": 404,
	} {
		if resp := p0Req(app, "GET", path, "127.0.0.1:4000", ""); resp.Status != want {
			t.Errorf("GET %s: want %d, got %d (%s)", path, want, resp.Status, resp.Body)
		}
	}
}

func TestResumableUploadGuards(t *testing.T) {
	dir := t.TempDir()
	app := New(Config{DisableStartupMessage: true})
	auth := func(next Handler) Handler {
		return func(c Ctx) error {
			if c.Get("X-Token") != "tok" {
				return Err(401, "unauthorized")
			}
			return next(c)
		}
	}
	app.MountResumableUploads("/up", dir,
		ResumableAuth(auth), ResumableMaxUploadBytes(10), ResumableQuotaBytes(15),
		ResumableTTL(time.Hour))

	do := func(method, path, body, offset string, authed bool) *TestResponse {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:4000"
		if authed {
			req.Header.Set("X-Token", "tok")
		}
		if offset != "" {
			req.Header.Set("Upload-Offset", offset)
		}
		return app.Test(req)
	}
	if resp := do("POST", "/up", "", "", false); resp.Status != 401 {
		t.Fatalf("unauthenticated create: %d", resp.Status)
	}
	resp := do("POST", "/up", "", "", true)
	if resp.Status != 201 {
		t.Fatalf("create: %d %s", resp.Status, resp.Body)
	}
	id := string(resp.Body)
	if !validUploadID(id) {
		t.Fatalf("issued id %q not valid form", id)
	}
	// ID sanitization: traversal / junk ids never touch the FS.
	for _, bad := range []string{"..%2f..%2fetc", "....", strings.Repeat("g", 48), id + ".part"} {
		if resp := do("PATCH", "/up/"+bad, "x", "0", true); resp.Status != 404 {
			t.Errorf("PATCH bad id %q: want 404, got %d", bad, resp.Status)
		}
	}
	if resp := do("PATCH", "/up/"+id, "0123456789", "0", true); resp.Status != 204 {
		t.Fatalf("patch 10 bytes: %d", resp.Status)
	}
	// Per-upload cap.
	if resp := do("PATCH", "/up/"+id, "x", "10", true); resp.Status != 413 {
		t.Fatalf("patch over MaxUploadBytes: want 413, got %d", resp.Status)
	}
	// Total quota: second upload, 10 used of 15, +6 must fail quota
	// (and would also be under its own 10 cap).
	resp2 := do("POST", "/up", "", "", true)
	id2 := string(resp2.Body)
	if resp := do("PATCH", "/up/"+id2, "012345", "0", true); resp.Status != 507 {
		t.Fatalf("patch over quota: want 507, got %d", resp.Status)
	}
	if resp := do("PATCH", "/up/"+id2, "01234", "0", true); resp.Status != 204 {
		t.Fatalf("patch within quota: %d", resp.Status)
	}
	// Expiry: backdate the file past TTL.
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, id+".part"), old, old); err != nil {
		t.Fatal(err)
	}
	if resp := do("HEAD", "/up/"+id, "", "", true); resp.Status != 410 {
		t.Fatalf("expired upload HEAD: want 410, got %d", resp.Status)
	}
}

func TestStrictFileConfigTypo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"addr":":9090","hardend":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFileConfig(path); err == nil {
		t.Fatal("misspelled key must fail strict load")
	}
	// Opt-outs: option, and in-file flag.
	if _, err := LoadFileConfigOpts(path, FileConfigAllowUnknownKeys(true)); err != nil {
		t.Fatalf("opt-out option: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"addr":":9090","hardend":true,"allowUnknownKeys":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFileConfig(path); err != nil {
		t.Fatalf("in-file opt-out: %v", err)
	}
	// Hardened fields map through, secret from env only.
	t.Setenv("VAYU_AUTH_SECRET", p0Secret)
	if err := os.WriteFile(path, []byte(`{"hardened":true,"allowPlainHTTP":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	fc, err := LoadFileConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := fc.AppConfig()
	if !cfg.Hardened || !cfg.AllowPlainHTTP || cfg.AuthSecret != p0Secret {
		t.Fatalf("AppConfig mapping: %+v", cfg)
	}
	// Half TLS pair never falls back to plain.
	fc.TLSCert = "cert.pem"
	if err := fc.ListenConfigured(New(cfg)); err == nil ||
		!strings.Contains(err.Error(), "must be set together") {
		t.Fatalf("half TLS pair: %v", err)
	}
}

func TestStrictEnvKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("VAYU_HARDENEDD=true\nMY_APP_KEY=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	app := New(Config{DisableStartupMessage: true})
	if err := app.LoadEnvFile(path); err == nil ||
		!strings.Contains(err.Error(), "VAYU_HARDENEDD") {
		t.Fatalf("unknown VAYU_* key must fail: %v", err)
	}
	optOut := New(Config{DisableStartupMessage: true, AllowUnknownConfigKeys: true})
	if err := optOut.LoadEnvFile(path); err != nil {
		t.Fatalf("opt-out: %v", err)
	}
	// VAYU_HARDENED in .env on a non-hardened app is an error, not a no-op.
	if err := os.WriteFile(path, []byte("VAYU_HARDENED=true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := app.LoadEnvFile(path); err == nil ||
		!strings.Contains(err.Error(), "Config.Hardened in code") {
		t.Fatalf("VAYU_HARDENED after New: %v", err)
	}
	// Bad numeric value errors instead of silently zeroing.
	if err := os.WriteFile(path, []byte("VAYU_MAX_BODY_BYTES=lots\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := app.LoadEnvFile(path); err == nil {
		t.Fatal("bad VAYU_MAX_BODY_BYTES must fail")
	}
}

func TestSecureCookiesHardenedAndSameSiteNone(t *testing.T) {
	withHardener(t, func(a *App, secret string) {})
	app := New(Config{Hardened: true, AuthSecret: p0Secret, AllowPlainHTTP: true,
		DisableStartupMessage: true})
	app.Get("/", func(c Ctx) error {
		c.SetCookieOpts("a", "1", CookieOptions{HTTPOnly: true})
		c.SetCookieOpts("b", "2", CookieOptions{Insecure: true})
		return c.SendString("ok")
	})
	resp := p0Req(app, "GET", "/", "127.0.0.1:4000", "")
	cookies := strings.Join(resp.Headers["Set-Cookie"], "\n")
	if !strings.Contains(cookies, "a=1;") || !strings.Contains(cookies, "Secure") {
		t.Fatalf("hardened cookie must be Secure: %q", cookies)
	}
	for _, line := range resp.Headers["Set-Cookie"] {
		if strings.HasPrefix(line, "b=") && strings.Contains(line, "Secure") {
			t.Fatalf("Insecure opt-out must be honored: %q", line)
		}
	}
	// SameSite=None forces Secure even on a plain app.
	plain := New(Config{DisableStartupMessage: true})
	plain.Get("/", func(c Ctx) error {
		c.SetCookieOpts("x", "1", CookieOptions{SameSite: "None"})
		return c.SendString("ok")
	})
	resp = p0Req(plain, "GET", "/", "127.0.0.1:4000", "")
	if got := strings.Join(resp.Headers["Set-Cookie"], "\n"); !strings.Contains(got, "Secure") {
		t.Fatalf("SameSite=None cookie must be Secure: %q", got)
	}
	var _ = http.MethodGet
}
