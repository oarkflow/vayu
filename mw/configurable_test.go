package mw

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
)

func okHandler(c vayu.Ctx) error { return c.SendString("ok") }

func runMW(mw vayu.Middleware, req *http.Request) *vayu.TestResponse {
	app := vayu.New()
	app.Use(mw)
	app.All("/", okHandler)
	app.All("/x", okHandler)
	return app.Test(req)
}

func getReq(path string, headers map[string]string) *http.Request {
	req, _ := http.NewRequest("GET", path, nil)
	req.Host = "example.com"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

// TestSkipAndEnabledBypass proves Skip and Enabled(false) actually
// bypass across core/security/resilience/rewrite/csrf/harden files.
// Each case would block, redirect, or set a header when active.
func TestSkipAndEnabledBypass(t *testing.T) {
	always := func(c vayu.Ctx) bool { return true }
	rbac := NewRBAC()
	store := NewAPIKeyStore()
	i18n := I18n{Translations: map[string]map[string]string{"en": {"hi": "hello"}}, Default: "en"}
	cb := &CircuitBreaker{Threshold: 1, Reset: time.Minute}
	// Open the breaker so active middleware would 503.
	app := vayu.New()
	app.Use(cb.Middleware())
	app.Get("/", func(c vayu.Ctx) error { return vayu.Err(500, "boom") })
	app.Test(getReq("/", nil))

	cases := []struct {
		name string
		skip vayu.Middleware
		off  vayu.Middleware
		req  func() *http.Request
		// header that must be absent when bypassed ("" = none)
		noHeader string
	}{
		{"Logger", Logger(LoggerSkip(always), LoggerWriter(&bytes.Buffer{})), Logger(LoggerEnabled(false), LoggerWriter(&bytes.Buffer{})), func() *http.Request { return getReq("/", nil) }, ""},
		{"CORS", CORSWithConfig(CORSConfig{}, CORSSkip(always)), CORSWithConfig(CORSConfig{}, CORSEnabled(false)), func() *http.Request { return getReq("/", nil) }, "Access-Control-Allow-Origin"},
		{"RequestID", RequestID(RequestIDSkip(always)), RequestID(RequestIDEnabled(false)), func() *http.Request { return getReq("/", nil) }, "X-Request-Id"},
		{"SecureHeaders", SecureHeaders(SecureHeadersSkip(always)), SecureHeaders(SecureHeadersEnabled(false)), func() *http.Request { return getReq("/", nil) }, "X-Frame-Options"},
		{"SecurityHeaders", SecurityHeaders(SecurityHeadersConfig{}, SecurityHeadersSkip(always)), SecurityHeaders(SecurityHeadersConfig{}, SecurityHeadersEnabled(false)), func() *http.Request { return getReq("/", nil) }, "Content-Security-Policy"},
		{"Helmet", Helmet(HelmetSkip(always)), Helmet(HelmetEnabled(false)), func() *http.Request { return getReq("/", nil) }, "X-Frame-Options"},
		{"RateLimit", RateLimit(0, time.Minute, RateLimitSkip(always)), RateLimit(0, time.Minute, RateLimitEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"PerIPRateLimit", PerIPRateLimit(0, time.Minute, PerIPRateLimitSkip(always)), PerIPRateLimit(0, time.Minute, PerIPRateLimitEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"AuthBearer", AuthBearerWithConfig(AuthBearerConfig{Tokens: []string{"tok"}}, AuthBearerSkip(always)), AuthBearerWithConfig(AuthBearerConfig{Tokens: []string{"tok"}}, AuthBearerEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"AuthAPIKey", AuthAPIKeyWithConfig(AuthAPIKeyConfig{Keys: []string{"k"}}, AuthAPIKeySkip(always)), AuthAPIKeyWithConfig(AuthAPIKeyConfig{Keys: []string{"k"}}, AuthAPIKeyEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"AuthFunc", AuthFuncWithConfig(AuthFuncConfig{Validate: func(c vayu.Ctx) bool { return false }}, AuthFuncSkip(always)), AuthFuncWithConfig(AuthFuncConfig{Validate: func(c vayu.Ctx) bool { return false }}, AuthFuncEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"BasicAuth", BasicAuth(map[string]string{"u": "p"}, BasicAuthSkip(always)), BasicAuth(map[string]string{"u": "p"}, BasicAuthEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"JWTAuth", JWTAuth("secret", JWTAuthSkip(always)), JWTAuth("secret", JWTAuthEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"APIKeyAuth", APIKeyAuth(store, APIKeyAuthSkip(always)), APIKeyAuth(store, APIKeyAuthEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"RequirePermission", RequirePermission(rbac, "admin", RequirePermissionSkip(always)), RequirePermission(rbac, "admin", RequirePermissionEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"RequireAuth", RequireAuth(RequireAuthSkip(always)), RequireAuth(RequireAuthEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"IPAllow", IPAllowWithConfig(IPAllowConfig{IPs: []string{"10.0.0.1"}}, IPAllowSkip(always)), IPAllowWithConfig(IPAllowConfig{IPs: []string{"10.0.0.1"}}, IPAllowEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"IPDeny", IPDenyWithConfig(IPDenyConfig{IPs: []string{""}}, IPDenySkip(always)), IPDenyWithConfig(IPDenyConfig{IPs: []string{""}}, IPDenyEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"Maintenance", MaintenanceWithConfig(MaintenanceConfig{RetryAfter: "60"}, MaintenanceSkip(always)), MaintenanceWithConfig(MaintenanceConfig{RetryAfter: "60"}, MaintenanceEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"BotGuard", BotGuard(BotGuardSkip(always)), BotGuard(BotGuardEnabled(false)), func() *http.Request { return getReq("/", map[string]string{"User-Agent": "sqlmap"}) }, ""},
		{"BodyLimit", BodyLimit(1, BodyLimitSkip(always)), BodyLimit(1, BodyLimitEnabled(false)), func() *http.Request {
			r, _ := http.NewRequest("POST", "/", strings.NewReader("hello world"))
			return r
		}, ""},
		{"Chaos", Chaos(0, 1, ChaosSkip(always)), Chaos(0, 1, ChaosEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"CircuitBreaker", cb.Middleware(CircuitBreakerSkip(always)), cb.Middleware(CircuitBreakerEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"ConcurrencyLimit", ConcurrencyLimit(0, ConcurrencyLimitSkip(always)), ConcurrencyLimit(0, ConcurrencyLimitEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"AdaptiveConcurrency", AdaptiveConcurrency(0, AdaptiveConcurrencySkip(always)), AdaptiveConcurrency(0, AdaptiveConcurrencyEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"CSRF", CSRF(CSRFSkip(always)), CSRF(CSRFEnabled(false)), func() *http.Request {
			r, _ := http.NewRequest("POST", "/", nil)
			return r
		}, "Set-Cookie"},
		{"CacheControl", CacheControl("no-store", CacheControlSkip(always)), CacheControl("no-store", CacheControlEnabled(false)), func() *http.Request { return getReq("/", nil) }, "Cache-Control"},
		{"NoCache", NoCache(NoCacheSkip(always)), NoCache(NoCacheEnabled(false)), func() *http.Request { return getReq("/", nil) }, "Cache-Control"},
		{"ResponseTime", ResponseTime(ResponseTimeSkip(always)), ResponseTime(ResponseTimeEnabled(false)), func() *http.Request { return getReq("/", nil) }, "X-Response-Time"},
		{"WWWRedirect", WWWRedirect(true, WWWRedirectSkip(always)), WWWRedirect(true, WWWRedirectEnabled(false)), func() *http.Request { return getReq("/", nil) }, "Location"},
		{"TrailingSlashRedirect", TrailingSlashRedirect(true, TrailingSlashRedirectSkip(always)), TrailingSlashRedirect(true, TrailingSlashRedirectEnabled(false)), func() *http.Request { return getReq("/x", nil) }, "Location"},
		{"HTTPSRedirect", HTTPSRedirect(HTTPSRedirectSkip(always)), HTTPSRedirect(HTTPSRedirectEnabled(false)), func() *http.Request {
			return getReq("/", map[string]string{"X-Forwarded-Proto": "http"})
		}, "Location"},
		{"MethodOverride", MethodOverride(MethodOverrideSkip(always)), MethodOverride(MethodOverrideEnabled(false)), func() *http.Request {
			r, _ := http.NewRequest("POST", "/", nil)
			r.Header.Set("X-HTTP-Method-Override", "DELETE")
			return r
		}, ""},
		{"Rewrite", Rewrite(map[string]string{"/": "/x"}, RewriteSkip(always)), Rewrite(map[string]string{"/": "/x"}, RewriteEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"VersionMiddleware", VersionMiddleware(VersionSkip(always)), VersionMiddleware(VersionEnabled(false)), func() *http.Request {
			return getReq("/", map[string]string{"X-API-Version": "2"})
		}, "X-Api-Version"},
		{"APIVersion", APIVersion(APIVersionSkip(always)), APIVersion(APIVersionEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"RealIP", RealIPWithConfig(RealIPConfig{}, RealIPSkip(always)), RealIPWithConfig(RealIPConfig{}, RealIPEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"I18n", i18n.Middleware(I18nSkip(always)), i18n.Middleware(I18nEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"SkipAuthMiddleware", SkipAuthMiddleware(SkipAuthSkip(always)), SkipAuthMiddleware(SkipAuthEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
		{"Timeout", Timeout(time.Nanosecond, TimeoutSkip(always)), Timeout(time.Nanosecond, TimeoutEnabled(false)), func() *http.Request { return getReq("/", nil) }, ""},
	}
	for _, tc := range cases {
		for _, variant := range []struct {
			name string
			mw   vayu.Middleware
		}{{"skip", tc.skip}, {"disabled", tc.off}} {
			resp := runMW(variant.mw, tc.req())
			if resp.Status != 200 || resp.String() != "ok" {
				t.Errorf("%s/%s: status=%d body=%q, want 200 ok", tc.name, variant.name, resp.Status, resp.String())
			}
			if tc.noHeader != "" {
				if _, ok := resp.Headers[tc.noHeader]; ok {
					t.Errorf("%s/%s: header %s present despite bypass", tc.name, variant.name, tc.noHeader)
				}
			}
		}
	}
}

func TestRecoverSkipAndCustomMessage(t *testing.T) {
	// Active: custom message/status.
	app := vayu.New()
	app.Use(Recover(RecoverMessage("custom boom"), RecoverStatus(503)))
	app.Get("/", func(c vayu.Ctx) error { panic("x") })
	resp := app.Test(getReq("/", nil))
	if resp.Status != 503 || !strings.Contains(resp.String(), "custom boom") {
		t.Fatalf("recover custom: %d %q", resp.Status, resp.String())
	}
	// Skipped: core dispatch still recovers (fh gap 2.2) -> 500.
	app2 := vayu.New()
	app2.Use(Recover(RecoverSkip(func(c vayu.Ctx) bool { return true })))
	app2.Get("/", func(c vayu.Ctx) error { panic("x") })
	if resp := app2.Test(getReq("/", nil)); resp.Status != 500 {
		t.Fatalf("skipped Recover: core should return 500, got %d", resp.Status)
	}
}

func TestCompressSkipTypesAndEnabled(t *testing.T) {
	big := strings.Repeat("hello world ", 200)
	handler := func(c vayu.Ctx) error {
		c.SetContentType("text/plain")
		return c.SendString(big)
	}
	mk := func(mw vayu.Middleware) *vayu.TestResponse {
		app := vayu.New()
		app.Use(mw)
		app.Get("/", handler)
		return app.Test(getReq("/", map[string]string{"Accept-Encoding": "gzip"}))
	}
	if resp := mk(Compress(CompressMinBytes(10))); resp.Headers["Content-Encoding"] == nil {
		t.Fatal("compress active: expected gzip")
	}
	if resp := mk(Compress(CompressMinBytes(10), CompressEnabled(false))); resp.Headers["Content-Encoding"] != nil {
		t.Fatal("compress disabled: unexpected gzip")
	}
	if resp := mk(Compress(CompressMinBytes(10), CompressSkip(func(c vayu.Ctx) bool { return true }))); resp.Headers["Content-Encoding"] != nil {
		t.Fatal("compress skipped: unexpected gzip")
	}
	// Types filter: only application/json -> text/plain not compressed.
	if resp := mk(Compress(CompressMinBytes(10), CompressTypes([]string{"application/json"}))); resp.Headers["Content-Encoding"] != nil {
		t.Fatal("compress types: text/plain should not compress")
	}
	if resp := mk(Compress(CompressMinBytes(10), CompressTypes([]string{"text/"}))); resp.Headers["Content-Encoding"] == nil {
		t.Fatal("compress types: text/ should compress")
	}
}

func TestCustomHeaderMessageOptions(t *testing.T) {
	// AuthBearer custom header/scheme/message/challenge.
	mw := AuthBearerWithConfig(AuthBearerConfig{Tokens: []string{"tok"}},
		AuthBearerHeader("X-Auth"), AuthBearerScheme("Token"),
		AuthBearerMessage("nope"), AuthBearerChallenge("Token realm=x"))
	if resp := runMW(mw, getReq("/", map[string]string{"X-Auth": "Token tok"})); resp.Status != 200 {
		t.Fatalf("bearer custom ok: %d", resp.Status)
	}
	resp := runMW(mw, getReq("/", nil))
	if resp.Status != 401 || !strings.Contains(resp.String(), "nope") {
		t.Fatalf("bearer custom message: %d %q", resp.Status, resp.String())
	}
	if got := resp.Headers["Www-Authenticate"]; len(got) == 0 || got[0] != "Token realm=x" {
		t.Fatalf("bearer challenge: %v", resp.Headers)
	}
	// AuthAPIKey custom header/message.
	mw2 := AuthAPIKeyWithConfig(AuthAPIKeyConfig{Keys: []string{"k"}},
		AuthAPIKeyHeader("X-Key"), AuthAPIKeyMessage("bad key"))
	if resp := runMW(mw2, getReq("/", map[string]string{"X-Key": "k"})); resp.Status != 200 {
		t.Fatalf("apikey custom ok: %d", resp.Status)
	}
	if resp := runMW(mw2, getReq("/", nil)); resp.Status != 401 || !strings.Contains(resp.String(), "bad key") {
		t.Fatalf("apikey custom message: %d %q", resp.Status, resp.String())
	}
	// RequirePermission custom locals key/message.
	rbac := NewRBAC()
	rbac.Define("admin", "write")
	setRole := func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error { c.Locals("myrole", "admin"); return next(c) }
	}
	app := vayu.New()
	app.Use(setRole, RequirePermission(rbac, "write", RequirePermissionLocalsKey("myrole")))
	app.Get("/", okHandler)
	if resp := app.Test(getReq("/", nil)); resp.Status != 200 {
		t.Fatalf("require-permission custom locals: %d", resp.Status)
	}
	resp = runMW(RequirePermission(rbac, "write", RequirePermissionMessage("denied %s!")), getReq("/", nil))
	if resp.Status != 403 || !strings.Contains(resp.String(), "denied write!") {
		t.Fatalf("require-permission message: %d %q", resp.Status, resp.String())
	}
	// PerIPRateLimit custom message + ErrorHandler; BasicAuth ErrorHandler.
	mw3 := PerIPRateLimit(0, time.Minute, PerIPRateLimitMessage("slow down"))
	if resp := runMW(mw3, getReq("/", nil)); resp.Status != 429 || !strings.Contains(resp.String(), "slow down") {
		t.Fatalf("per-ip message: %d %q", resp.Status, resp.String())
	}
	mw4 := BasicAuth(map[string]string{"u": "p"}, BasicAuthErrorHandler(
		func(c vayu.Ctx, err error) error { return vayu.Err(499, "handled") }))
	if resp := runMW(mw4, getReq("/", nil)); resp.Status != 499 {
		t.Fatalf("basic auth error handler: %d %q", resp.Status, resp.String())
	}
	// I18n custom locals keys.
	i18n := I18n{Translations: map[string]map[string]string{"np": {"hi": "namaste"}}, Default: "np"}
	app2 := vayu.New()
	app2.Use(i18n.Middleware(I18nLocalsKey("lang"), I18nTranslatorKey("tr")))
	app2.Get("/", func(c vayu.Ctx) error {
		tr := c.Locals("tr").(func(string) string)
		return c.SendString(c.Locals("lang").(string) + ":" + tr("hi"))
	})
	if resp := app2.Test(getReq("/", nil)); resp.String() != "np:namaste" {
		t.Fatalf("i18n custom keys: %q", resp.String())
	}
	// Metering custom metric names.
	app3 := vayu.New()
	app3.Use(MeteringMiddleware(app3, func(c vayu.Ctx) string { return "t1" },
		MeteringRequestsMetric("reqs"), MeteringBytesMetric("-")))
	app3.Get("/", okHandler)
	app3.Test(getReq("/", nil))
	if got := MeterFor(app3).Usage("t1"); got["reqs"] != 1 || got["bytes_out"] != 0 {
		t.Fatalf("metering custom metrics: %v", got)
	}
	// SecurityHeaders custom values + omit.
	resp = runMW(SecurityHeaders(SecurityHeadersConfig{ContentTypeOptions: "-", XSSProtection: "1; mode=block"}), getReq("/", nil))
	if _, ok := resp.Headers["X-Content-Type-Options"]; ok {
		t.Fatal("security headers: nosniff should be omitted")
	}
	if got := resp.Headers["X-Xss-Protection"]; len(got) == 0 || got[0] != "1; mode=block" {
		t.Fatalf("security headers xss: %v", resp.Headers)
	}
	// SBOM version is current.
	sbom := SBOM(vayu.New())
	comp := sbom["components"].([]vayu.Map)[0]
	if comp["version"] != vayu.Version {
		t.Fatalf("sbom version %v != %s", comp["version"], vayu.Version)
	}
}

func TestConfigureTreeAppliesAndOptionsOverride(t *testing.T) {
	app := vayu.New(vayu.Config{Defaults: vayu.Map{
		"mw": vayu.Map{
			"logger":               vayu.Map{"format": "json"},
			"recover":              vayu.Map{"message": "tree boom"},
			"compress":             vayu.Map{"min_bytes": 5},
			"timeout":              vayu.Map{"duration": time.Nanosecond, "message": "tree timeout"},
			"cache_control":        vayu.Map{"value": "tree-cache"},
			"basic_auth":           vayu.Map{"realm": "tree-realm"},
			"jwt_auth":             vayu.Map{"header": "X-JWT", "scheme": "Token"},
			"response_cache":       vayu.Map{"ttl": time.Minute, "header": "X-Tree-Cache"},
			"helmet":               vayu.Map{"frame_options": "SAMEORIGIN"},
			"security_headers":     vayu.Map{"frame_options": "SAMEORIGIN"},
			"secure_headers":       vayu.Map{"frame_options": "DENY"},
			"ip_deny":              vayu.Map{"message": "tree denied"},
			"maintenance":          vayu.Map{"message": "tree maintenance", "retry_after": "99"},
			"api_version":          vayu.Map{"header": "X-Ver", "default": "7"},
			"concurrency_limit":    vayu.Map{"limit": 0, "message": "tree busy"},
			"per_ip_rate_limit":    vayu.Map{"limit": 0, "message": "tree slow"},
			"bot_guard":            vayu.Map{"message": "tree bot"},
			"api_key_auth":         vayu.Map{"header": "X-Tree-Key"},
			"require_auth":         vayu.Map{"message": "tree auth"},
			"chaos":                vayu.Map{"error_rate": 1.0, "message": "tree chaos"},
			"adaptive_concurrency": vayu.Map{"initial": 0, "message": "tree adaptive"},
			"rewrite":              vayu.Map{"status": 302},
			"www_redirect":         vayu.Map{"status": 308},
			"method_override":      vayu.Map{"header": "X-Override"},
			"body_limit":           vayu.Map{"max": 1, "message": "tree big"},
			"no_cache":             vayu.Map{"value": "tree-nocache"},
			"response_time":        vayu.Map{"header": "X-Tree-Time"},
			"real_ip":              vayu.Map{"locals_key": "tree_ip"},
			"version":              vayu.Map{"header": "X-Tree-Version"},
			"auth_bearer":          vayu.Map{"header": "X-Auth", "scheme": "Token", "message": "tree bearer"},
			"auth_api_key":         vayu.Map{"header": "X-Key2", "message": "tree key"},
			"idempotency":          vayu.Map{"header": "X-Idem", "replay_header": "X-Replayed"},
			"csrf":                 vayu.Map{"cookie_name": "tree_csrf"},
			"request_id":           vayu.Map{"header": "X-Tree-Id"},
			"rate_limit":           vayu.Map{"limit": 0, "message": "tree rate"},
			"cors":                 vayu.Map{"origin": "https://tree.example"},
		},
	}})
	mw := Configure(app)

	check := func(name string, m vayu.Middleware, req *http.Request, wantStatus int, wantBodySub string) *vayu.TestResponse {
		t.Helper()
		resp := runMW(m, req)
		if resp.Status != wantStatus {
			t.Errorf("%s: status %d want %d body %q", name, resp.Status, wantStatus, resp.String())
		}
		if wantBodySub != "" && !strings.Contains(resp.String(), wantBodySub) {
			t.Errorf("%s: body %q missing %q", name, resp.String(), wantBodySub)
		}
		return resp
	}

	// Header-effect mw.
	resp := check("request_id tree", mw.RequestID(), getReq("/", nil), 200, "ok")
	if resp.Headers["X-Tree-Id"] == nil {
		t.Errorf("request_id tree header missing: %v", resp.Headers)
	}
	resp = check("cache_control tree", mw.CacheControl(), getReq("/", nil), 200, "")
	if got := resp.Headers["Cache-Control"]; len(got) == 0 || got[0] != "tree-cache" {
		t.Errorf("cache_control tree: %v", resp.Headers)
	}
	// Call-site option overrides tree.
	resp = check("cache_control override", mw.CacheControl(CacheControlValue("site-cache")), getReq("/", nil), 200, "")
	if got := resp.Headers["Cache-Control"]; len(got) == 0 || got[0] != "site-cache" {
		t.Errorf("cache_control override: %v", resp.Headers)
	}
	resp = check("no_cache tree", mw.NoCache(), getReq("/", nil), 200, "")
	if got := resp.Headers["Cache-Control"]; len(got) == 0 || got[0] != "tree-nocache" {
		t.Errorf("no_cache tree: %v", resp.Headers)
	}
	resp = check("response_time tree", mw.ResponseTime(), getReq("/", nil), 200, "")
	if resp.Headers["X-Tree-Time"] == nil {
		t.Errorf("response_time tree: %v", resp.Headers)
	}
	resp = check("helmet tree", mw.Helmet(), getReq("/", nil), 200, "")
	if got := resp.Headers["X-Frame-Options"]; len(got) == 0 || got[0] != "SAMEORIGIN" {
		t.Errorf("helmet tree: %v", resp.Headers)
	}
	resp = check("security_headers tree", mw.SecurityHeaders(), getReq("/", nil), 200, "")
	if got := resp.Headers["X-Frame-Options"]; len(got) == 0 || got[0] != "SAMEORIGIN" {
		t.Errorf("security_headers tree: %v", resp.Headers)
	}
	resp = check("secure_headers tree", mw.SecureHeaders(), getReq("/", nil), 200, "")
	if got := resp.Headers["X-Frame-Options"]; len(got) == 0 || got[0] != "DENY" {
		t.Errorf("secure_headers tree: %v", resp.Headers)
	}
	resp = check("cors tree", mw.CORS(), getReq("/", nil), 200, "")
	if got := resp.Headers["Access-Control-Allow-Origin"]; len(got) == 0 || got[0] != "https://tree.example" {
		t.Errorf("cors tree: %v", resp.Headers)
	}
	resp = check("csrf tree", mw.CSRF(), getReq("/", nil), 200, "")
	if got := resp.Headers["Set-Cookie"]; len(got) == 0 || !strings.Contains(got[0], "tree_csrf=") {
		t.Errorf("csrf tree: %v", resp.Headers)
	}
	resp = check("version tree", mw.VersionMiddleware(), getReq("/", map[string]string{"X-Tree-Version": "3"}), 200, "")
	if resp.Headers["X-Tree-Version"] == nil {
		t.Errorf("version tree: %v", resp.Headers)
	}

	// Blocking/message mw from tree.
	check("basic_auth tree realm", mw.BasicAuth(map[string]string{"u": "p"}), getReq("/", nil), 401, "")
	resp = runMW(mw.BasicAuth(map[string]string{"u": "p"}), getReq("/", nil))
	if got := resp.Headers["Www-Authenticate"]; len(got) == 0 || !strings.Contains(got[0], "tree-realm") {
		t.Errorf("basic_auth tree realm header: %v", resp.Headers)
	}
	check("maintenance tree", mw.Maintenance(), getReq("/", nil), 503, "tree maintenance")
	check("concurrency tree", mw.ConcurrencyLimit(), getReq("/", nil), 503, "tree busy")
	check("per_ip tree", mw.PerIPRateLimit(), getReq("/", nil), 429, "tree slow")
	check("rate_limit tree", mw.RateLimit(), getReq("/", nil), 429, "tree rate")
	check("bot_guard tree", mw.BotGuard(), getReq("/", map[string]string{"User-Agent": "nikto"}), 403, "tree bot")
	check("require_auth tree", mw.RequireAuth(), getReq("/", nil), 401, "tree auth")
	check("chaos tree", mw.Chaos(), getReq("/", nil), 503, "tree chaos")
	check("adaptive tree", mw.AdaptiveConcurrency(), getReq("/", nil), 503, "tree adaptive")
	check("auth_bearer tree", mw.AuthBearer("tok"), getReq("/", nil), 401, "tree bearer")
	check("auth_bearer tree ok", mw.AuthBearer("tok"), getReq("/", map[string]string{"X-Auth": "Token tok"}), 200, "ok")
	check("auth_bearer opts override", mw.AuthBearerOpts(AuthBearerTokens([]string{"tok"}), AuthBearerHeader("Authorization"), AuthBearerScheme("Bearer")),
		getReq("/", map[string]string{"Authorization": "Bearer tok"}), 200, "ok")
	check("auth_api_key tree", mw.AuthAPIKey("k"), getReq("/", nil), 401, "tree key")
	check("auth_api_key tree ok", mw.AuthAPIKey("k"), getReq("/", map[string]string{"X-Key2": "k"}), 200, "ok")
	store := NewAPIKeyStore()
	key := store.Create("owner")
	check("api_key_auth tree", mw.APIKeyAuth(store), getReq("/", map[string]string{"X-Tree-Key": key}), 200, "ok")
	// JWT tree header/scheme.
	token, err := JWTSign("s3cret-but-at-least-32-bytes-long!!", vayu.Map{"sub": "u1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	check("jwt tree", mw.JWTAuth("s3cret-but-at-least-32-bytes-long!!"), getReq("/", map[string]string{"X-JWT": "Token " + token}), 200, "ok")
	// Body limit / method override / rewrite / www from tree.
	postReq, _ := http.NewRequest("POST", "/", strings.NewReader("hello"))
	check("body_limit tree", mw.BodyLimit(), postReq, 413, "tree big")
	resp = check("rewrite tree status", mw.Rewrite(map[string]string{"/": "/x"}), getReq("/", nil), 302, "")
	if got := resp.Headers["Location"]; len(got) == 0 || got[0] != "/x" {
		t.Errorf("rewrite tree location: %v", resp.Headers)
	}
	check("www tree status", mw.WWWRedirect(), getReq("/", nil), 308, "")
	// Timeout tree message (handler sleeps past 1ns deadline).
	slowApp := vayu.New()
	slowApp.Use(mw.Timeout())
	slowApp.Get("/", func(c vayu.Ctx) error { time.Sleep(20 * time.Millisecond); return c.SendString("ok") })
	if resp := slowApp.Test(getReq("/", nil)); resp.Status != 504 || !strings.Contains(resp.String(), "tree timeout") {
		t.Errorf("timeout tree: %d %q", resp.Status, resp.String())
	}
	// Recover tree message.
	panicApp := vayu.New()
	panicApp.Use(mw.Recover())
	panicApp.Get("/", func(c vayu.Ctx) error { panic("x") })
	if resp := panicApp.Test(getReq("/", nil)); !strings.Contains(resp.String(), "tree boom") {
		t.Errorf("recover tree: %q", resp.String())
	}
	// Idempotency tree header + replay header.
	idemApp := vayu.New()
	idemApp.Use(mw.Idempotency())
	calls := 0
	idemApp.Post("/", func(c vayu.Ctx) error { calls++; return c.JSONMap(vayu.Map{"n": calls}) })
	r1, _ := http.NewRequest("POST", "/", nil)
	r1.Header.Set("X-Idem", "key1")
	idemApp.Test(r1)
	r2, _ := http.NewRequest("POST", "/", nil)
	r2.Header.Set("X-Idem", "key1")
	resp = idemApp.Test(r2)
	if calls != 1 || resp.Headers["X-Replayed"] == nil {
		t.Errorf("idempotency tree: calls=%d headers=%v", calls, resp.Headers)
	}
	// Enabled=false from tree.
	appOff := vayu.New(vayu.Config{Defaults: vayu.Map{"mw": vayu.Map{
		"maintenance": vayu.Map{"enabled": false},
		"bot_guard":   vayu.Map{"enabled": false},
	}}})
	mwOff := Configure(appOff)
	check("maintenance tree disabled", mwOff.Maintenance(), getReq("/", nil), 200, "ok")
	check("bot_guard tree disabled", mwOff.BotGuard(), getReq("/", map[string]string{"User-Agent": "sqlmap"}), 200, "ok")
}
