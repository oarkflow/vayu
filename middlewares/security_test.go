package middlewares_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/apikey"
	"github.com/oarkflow/vayu/middlewares/basicauth"
	"github.com/oarkflow/vayu/middlewares/bodylimit"
	"github.com/oarkflow/vayu/middlewares/botguard"
	"github.com/oarkflow/vayu/middlewares/cors"
	"github.com/oarkflow/vayu/middlewares/csrf"
	"github.com/oarkflow/vayu/middlewares/dedup"
	"github.com/oarkflow/vayu/middlewares/helmet"
	"github.com/oarkflow/vayu/middlewares/hostguard"
	"github.com/oarkflow/vayu/middlewares/ipfilter"
	"github.com/oarkflow/vayu/middlewares/jwtauth"
	"github.com/oarkflow/vayu/middlewares/lockout"
	"github.com/oarkflow/vayu/middlewares/logger"
	"github.com/oarkflow/vayu/middlewares/ratelimit"
	"github.com/oarkflow/vayu/middlewares/rbac"
	"github.com/oarkflow/vayu/middlewares/replayguard"
)

func do(app *vayu.App, method, path, body string, h map[string]string) int {
	req, _ := http.NewRequest(method, path, strings.NewReader(body))
	for k, v := range h {
		req.Header.Set(k, v)
	}
	return app.Test(req).Status
}

func ok(c vayu.Ctx) error { return c.SendString("ok") }

func TestRateLimitBlocksAfterLimit(t *testing.T) {
	app := vayu.New()
	app.Use(ratelimit.New(3, time.Minute))
	app.Get("/", ok)
	var codes []int
	for i := 0; i < 5; i++ {
		codes = append(codes, do(app, "GET", "/", "", nil))
	}
	if codes[0] != 200 || codes[2] != 200 || codes[3] != 429 || codes[4] != 429 {
		t.Fatalf("unexpected sequence %v", codes)
	}
}

func TestBodyLimit(t *testing.T) {
	app := vayu.New()
	app.Use(bodylimit.New(10))
	app.Post("/", ok)
	if c := do(app, "POST", "/", "small", nil); c != 200 {
		t.Fatalf("small body: %d", c)
	}
	if c := do(app, "POST", "/", strings.Repeat("x", 11), nil); c != 413 {
		t.Fatalf("oversized body: %d", c)
	}
}

func TestBasicAuth(t *testing.T) {
	app := vayu.New()
	app.Use(basicauth.New(map[string]string{"alice": "s3cret"}))
	app.Get("/", ok)
	enc := func(s string) map[string]string {
		return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(s))}
	}
	cases := []struct {
		name string
		h    map[string]string
		want int
	}{
		{"none", nil, 401},
		{"good", enc("alice:s3cret"), 200},
		{"wrong password", enc("alice:nope"), 401},
		{"unknown user", enc("bob:s3cret"), 401},
		{"prefix of password", enc("alice:s3cre"), 401},
		{"malformed", map[string]string{"Authorization": "Basic !!!"}, 401},
		{"wrong scheme", map[string]string{"Authorization": "Bearer x"}, 401},
	}
	for _, tc := range cases {
		if got := do(app, "GET", "/", "", tc.h); got != tc.want {
			t.Errorf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}
}

func TestJWTAuth(t *testing.T) {
	const secret = "k"
	app := vayu.New()
	app.Use(jwtauth.New(secret))
	app.Get("/", ok)
	good, _ := jwtauth.JWTSign(secret, vayu.Map{"sub": "u1"}, time.Hour)
	expired, _ := jwtauth.JWTSign(secret, vayu.Map{"sub": "u1"}, -time.Hour)
	other, _ := jwtauth.JWTSign("different", vayu.Map{"sub": "u1"}, time.Hour)
	parts := strings.Split(good, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + "." + parts[2]
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	cases := []struct {
		name string
		h    map[string]string
		want int
	}{
		{"missing", nil, 401},
		{"valid", bearer(good), 200},
		{"expired", bearer(expired), 401},
		{"wrong key", bearer(other), 401},
		{"tampered payload", bearer(tampered), 401},
		{"alg none", bearer(none), 401},
		{"garbage", bearer("not.a.jwt"), 401},
		{"empty token", bearer(""), 401},
	}
	for _, tc := range cases {
		if got := do(app, "GET", "/", "", tc.h); got != tc.want {
			t.Errorf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}
}

func TestReplayGuard(t *testing.T) {
	app := vayu.New()
	app.Use(replayguard.New())
	app.Get("/", ok)
	now := func(d time.Duration) string { return strconv.FormatInt(time.Now().Add(d).Unix(), 10) }
	h := func(nonce, ts string) map[string]string {
		return map[string]string{"X-Nonce": nonce, "X-Timestamp": ts}
	}
	if c := do(app, "GET", "/", "", nil); c != 400 {
		t.Errorf("missing headers: %d", c)
	}
	if c := do(app, "GET", "/", "", h("n1", now(0))); c != 200 {
		t.Errorf("first use: %d", c)
	}
	if c := do(app, "GET", "/", "", h("n1", now(0))); c != 409 {
		t.Errorf("replayed nonce: %d", c)
	}
	if c := do(app, "GET", "/", "", h("n2", now(-time.Hour))); c != 401 {
		t.Errorf("stale timestamp: %d", c)
	}
	if c := do(app, "GET", "/", "", h("n3", now(time.Hour))); c != 401 {
		t.Errorf("future timestamp: %d", c)
	}
	if c := do(app, "GET", "/", "", h("n4", "abc")); c != 400 {
		t.Errorf("bad timestamp: %d", c)
	}
}

func TestDedupSuppressesDuplicates(t *testing.T) {
	app := vayu.New()
	app.Use(dedup.New(time.Minute))
	app.Post("/", ok)
	k := map[string]string{"X-Idempotency-Key": "abc"}
	if c := do(app, "POST", "/", "x", k); c != 200 {
		t.Fatalf("first: %d", c)
	}
	if c := do(app, "POST", "/", "x", k); c != 409 {
		t.Fatalf("duplicate: %d", c)
	}
	if c := do(app, "POST", "/", "x", map[string]string{"X-Idempotency-Key": "other"}); c != 200 {
		t.Fatalf("different key: %d", c)
	}
}

func TestLockout(t *testing.T) {
	l := lockout.New(3, time.Minute, time.Minute)
	for i := 0; i < 2; i++ {
		l.Fail("alice")
		if err := l.Check("alice"); err != nil {
			t.Fatalf("locked too early after %d failures", i+1)
		}
	}
	l.Fail("alice")
	if err := l.Check("alice"); err == nil {
		t.Fatal("expected lockout after 3 failures")
	}
	if err := l.Check("bob"); err != nil {
		t.Fatal("lockout leaked to another key")
	}
	l.Success("alice")
	if err := l.Check("alice"); err != nil {
		t.Fatalf("success should clear: %v", err)
	}
}

func TestIPFilterOverRealSocket(t *testing.T) {
	get := func(mw vayu.Middleware) int {
		app := vayu.New()
		app.Use(mw)
		app.Get("/", ok)
		if err := app.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer app.Shutdown(nil)
		resp, err := http.Get("http://" + app.Addr() + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get(ipfilter.IPAllow("127.0.0.1")); c != 200 {
		t.Errorf("allow exact: %d", c)
	}
	if c := get(ipfilter.IPAllow("127.0.0.10")); c != 403 {
		t.Errorf("allow different ip sharing a prefix must be blocked: %d", c)
	}
	if c := get(ipfilter.IPAllow("127.0.0.0/8")); c != 200 {
		t.Errorf("allow cidr: %d", c)
	}
	if c := get(ipfilter.IPAllow()); c != 403 {
		t.Errorf("empty allowlist must deny: %d", c)
	}
	if c := get(ipfilter.IPDeny("127.0.0.1")); c != 403 {
		t.Errorf("deny exact: %d", c)
	}
	if c := get(ipfilter.IPDeny("127.0.0.11")); c != 200 {
		t.Errorf("deny must not over-block: %d", c)
	}
}

func TestCSRF(t *testing.T) {
	app := vayu.New()
	app.Use(csrf.New())
	app.Get("/", func(c vayu.Ctx) error { return c.SendString(c.Locals("csrf").(string)) })
	app.Post("/", ok)
	// Safe request issues a cookie and a token.
	req, _ := http.NewRequest("GET", "/", nil)
	resp := app.Test(req)
	if resp.Status != 200 {
		t.Fatalf("get: %d", resp.Status)
	}
	tok := resp.String()
	if len(tok) < 16 {
		t.Fatalf("token too short: %q", tok)
	}
	post := func(h map[string]string) int { return do(app, "POST", "/", "", h) }
	cookie := "vayu_csrf=" + tok
	if c := post(nil); c != 403 {
		t.Errorf("no token: %d", c)
	}
	if c := post(map[string]string{"Cookie": cookie}); c != 403 {
		t.Errorf("cookie only: %d", c)
	}
	if c := post(map[string]string{"Cookie": cookie, "X-CSRF-Token": "wrong"}); c != 403 {
		t.Errorf("wrong token: %d", c)
	}
	if c := post(map[string]string{"Cookie": cookie, "X-CSRF-Token": tok}); c != 200 {
		t.Errorf("matching token: %d", c)
	}
	if c := post(map[string]string{"Cookie": cookie, "X-CSRF-Token": tok[:len(tok)-1]}); c != 403 {
		t.Errorf("truncated token: %d", c)
	}
}

func TestHostGuard(t *testing.T) {
	app := vayu.New()
	app.Use(hostguard.New("example.com"))
	app.Get("/", ok)
	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	if s := app.Test(req).Status; s != 200 {
		t.Errorf("allowed host: %d", s)
	}
	req, _ = http.NewRequest("GET", "http://evil.test/", nil)
	if s := app.Test(req).Status; s != 421 {
		t.Errorf("other host: %d", s)
	}
}

func TestAPIKeyStore(t *testing.T) {
	st := apikey.NewAPIKeyStore()
	k := st.Create("svc-a")
	if owner, ok := st.Verify(k); !ok || owner != "svc-a" {
		t.Fatalf("verify: %v %v", owner, ok)
	}
	if _, ok := st.Verify(k + "x"); ok {
		t.Fatal("altered key verified")
	}
	if _, ok := st.Verify(""); ok {
		t.Fatal("empty key verified")
	}
	st.Revoke(k)
	if _, ok := st.Verify(k); ok {
		t.Fatal("revoked key still verifies")
	}
	app := vayu.New()
	st2 := apikey.NewAPIKeyStore()
	good := st2.Create("o")
	app.Use(apikey.New(st2))
	app.Get("/", ok)
	if c := do(app, "GET", "/", "", nil); c != 401 {
		t.Errorf("missing key: %d", c)
	}
	if c := do(app, "GET", "/", "", map[string]string{"X-API-Key": good}); c != 200 {
		t.Errorf("good key: %d", c)
	}
	if c := do(app, "GET", "/", "", map[string]string{"X-API-Key": "bad"}); c != 401 {
		t.Errorf("bad key: %d", c)
	}
}

func TestRBAC(t *testing.T) {
	r := rbac.NewRBAC()
	r.Define("admin", "users.write", "users.read")
	r.Define("viewer", "users.read")
	if !r.Can("admin", "users.write") || r.Can("viewer", "users.write") || r.Can("ghost", "users.read") {
		t.Fatal("role/permission matrix wrong")
	}
	if r.Can("viewer", "") || r.Can("", "users.read") {
		t.Fatal("empty role or permission must never be granted")
	}
}

func TestCORS(t *testing.T) {
	hdr := func(app *vayu.App, method, origin string, extra map[string]string) http.Header {
		req, _ := http.NewRequest(method, "/", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		return http.Header(app.Test(req).Headers)
	}
	// Explicit origins: only a matching origin is echoed, never the list.
	app := vayu.New()
	app.Use(cors.NewWithConfig(cors.Config{Origins: []string{"https://a.example", "https://b.example"}, Credentials: true}))
	app.Get("/", ok)
	if got := hdr(app, "GET", "https://a.example", nil).Get("Access-Control-Allow-Origin"); got != "https://a.example" {
		t.Errorf("matching origin: %q", got)
	}
	if got := hdr(app, "GET", "https://evil.example", nil).Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("unlisted origin must get no header, got %q", got)
	}
	if got := hdr(app, "GET", "https://a.example.evil.com", nil).Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("suffix lookalike matched: %q", got)
	}
	if got := hdr(app, "GET", "null", nil).Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("null origin matched: %q", got)
	}
	h := hdr(app, "GET", "https://evil.example", nil)
	if h.Get("Access-Control-Allow-Credentials") != "" {
		t.Error("credentials header leaked to a denied origin")
	}
	if !strings.Contains(h.Get("Vary"), "Origin") {
		t.Error("missing Vary: Origin")
	}
	pf := hdr(app, "OPTIONS", "https://b.example", map[string]string{"Access-Control-Request-Method": "POST"})
	if pf.Get("Access-Control-Allow-Origin") != "https://b.example" || pf.Get("Access-Control-Allow-Methods") == "" {
		t.Errorf("preflight headers: %v", pf)
	}
	if pf := hdr(app, "OPTIONS", "https://evil.example", map[string]string{"Access-Control-Request-Method": "POST"}); pf.Get("Access-Control-Allow-Methods") != "" {
		t.Errorf("denied preflight leaked allow-methods: %v", pf)
	}
	// Wildcard works without credentials.
	open := vayu.New()
	open.Use(cors.New())
	open.Get("/", ok)
	if got := hdr(open, "GET", "https://any.example", nil).Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("wildcard: %q", got)
	}
	// Wildcard + credentials is refused at startup.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("wildcard with credentials must panic")
			}
		}()
		cors.NewWithConfig(cors.Config{Credentials: true})
	}()
}

func TestBotGuardAndHelmet(t *testing.T) {
	app := vayu.New()
	app.Use(botguard.New(), helmet.New())
	app.Get("/", ok)
	for ua, want := range map[string]int{"Mozilla/5.0": 200, "sqlmap/1.7": 403, "SQLMAP": 403, "": 200} {
		if got := do(app, "GET", "/", "", map[string]string{"User-Agent": ua}); got != want {
			t.Errorf("UA %q: %d want %d", ua, got, want)
		}
	}
	req, _ := http.NewRequest("GET", "/", nil)
	h := http.Header(app.Test(req).Headers)
	for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if h.Get(k) == "" {
			t.Errorf("helmet missing %s", k)
		}
	}
}

func TestLoggerStripsControlCharacters(t *testing.T) {
	var buf bytes.Buffer
	app := vayu.New(vayu.Config{DisableStartupMessage: true})
	app.Use(logger.New(logger.Writer(&buf)))
	app.Get("/*", func(c vayu.Ctx) error { return c.SendString("ok") })
	req := httptest.NewRequest("GET", "/x", nil)
	req.URL.Path = "/a\r\n2099-01-01 GET /forged 200\x1b[2J"
	app.Test(req)
	if strings.Count(strings.TrimSpace(buf.String()), "\n") != 0 {
		t.Fatalf("log injection: %q", buf.String())
	}
}
