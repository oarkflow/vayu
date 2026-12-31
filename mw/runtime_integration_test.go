package mw

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/httpsignature"
	"github.com/oarkflow/vayu/mw/ratelimit"
)

func okAppRT(mw ...vayu.Middleware) *vayu.App {
	app := vayu.New()
	for _, m := range mw {
		app.Use(m)
	}
	app.Get("/", func(c vayu.Ctx) error { return c.SendString("ok") })
	app.Post("/", func(c vayu.Ctx) error { return c.SendString("ok") })
	return app
}

func reqRT(method, path string, headers map[string]string) *http.Request {
	r, _ := http.NewRequest(method, path, strings.NewReader("hello"))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func TestTimeoutMiddlewareRecoversHandlerPanic(t *testing.T) {
	app := vayu.New()
	app.Use(Recover(), Timeout(time.Second))
	app.Get("/", func(c vayu.Ctx) error { panic("boom") })
	if resp := app.Test(reqRT("GET", "/", nil)); resp.Status != 500 {
		t.Fatalf("timeout panic: %d", resp.Status)
	}
}

func TestRequestIDMiddlewareRejectsUntrustedInput(t *testing.T) {
	long := strings.Repeat("a", 4000)
	app := okAppRT(RequestID())
	resp := app.Test(reqRT("GET", "/", map[string]string{"X-Request-Id": long}))
	if got := resp.Headers["X-Request-Id"][0]; got == long || len(got) > 128 {
		t.Fatalf("untrusted id echoed: len=%d", len(got))
	}
	app = okAppRT(RequestID(RequestIDTrustIncomingBool(true)))
	resp = app.Test(reqRT("GET", "/", map[string]string{"X-Request-Id": long}))
	if got := resp.Headers["X-Request-Id"][0]; got == long {
		t.Fatal("overlong trusted id echoed")
	}
	resp = app.Test(reqRT("GET", "/", map[string]string{"X-Request-Id": "abc-123"}))
	if got := resp.Headers["X-Request-Id"][0]; got != "abc-123" {
		t.Fatalf("valid trusted id not kept: %q", got)
	}
}

func TestRateLimitMiddlewareHeadersAndEviction(t *testing.T) {
	store := ratelimit.NewMemoryStore()
	app := okAppRT(RateLimit(2, time.Minute, RateLimitWithStore(store)))
	resp := app.Test(reqRT("GET", "/", nil))
	if resp.Headers["X-Ratelimit-Limit"][0] != "2" || resp.Headers["X-Ratelimit-Remaining"][0] != "1" {
		t.Fatalf("ratelimit headers: %v", resp.Headers)
	}
	app.Test(reqRT("GET", "/", nil))
	if resp := app.Test(reqRT("GET", "/", nil)); resp.Status != 429 {
		t.Fatalf("expected 429, got %d", resp.Status)
	}
	// Eviction: expired buckets swept on Take.
	s := ratelimit.NewMemoryStore()
	for i := 0; i < 5000; i++ {
		s.Take(strconv.Itoa(i), 1, time.Nanosecond)
	}
	time.Sleep(2 * time.Millisecond)
	for i := 0; i < 64; i++ {
		s.Take("new", 100, time.Minute)
	}
	if s.Len() > 100 {
		t.Fatalf("buckets not evicted: %d", s.Len())
	}
}

func TestCORSMiddleware(t *testing.T) {
	app := okAppRT(CORSWithConfig(CORSConfig{
		Origins:             []string{"https://*.example.com"},
		Credentials:         true,
		AllowPrivateNetwork: true,
	}))
	r := reqRT("OPTIONS", "/", map[string]string{
		"Origin": "https://api.example.com", "Access-Control-Request-Method": "GET",
		"Access-Control-Request-Private-Network": "true",
	})
	resp := app.Test(r)
	if resp.Headers["Access-Control-Allow-Origin"][0] != "https://api.example.com" {
		t.Fatalf("wildcard subdomain: %v", resp.Headers)
	}
	if resp.Headers["Access-Control-Allow-Private-Network"][0] != "true" {
		t.Fatal("private network header missing")
	}
	resp = app.Test(reqRT("GET", "/", map[string]string{"Origin": "https://example.com"}))
	if _, ok := resp.Headers["Access-Control-Allow-Origin"]; ok {
		t.Fatal("bare domain matched wildcard")
	}
	app2 := okAppRT(CORSWithConfig(CORSConfig{AllowOriginFunc: func(o string) bool {
		return o == "https://ok.test"
	}}))
	resp = app2.Test(reqRT("GET", "/", map[string]string{"Origin": "https://ok.test"}))
	if resp.Headers["Access-Control-Allow-Origin"][0] != "https://ok.test" {
		t.Fatal("AllowOriginFunc not honoured")
	}
}

func TestCSRFMiddlewareRequiresToken(t *testing.T) {
	app := okAppRT(CSRF())
	// Authorization header alone must not exempt anymore.
	resp := app.Test(reqRT("POST", "/", map[string]string{"Authorization": "Bearer x"}))
	if resp.Status != 403 {
		t.Fatalf("auth-exempt csrf: %d", resp.Status)
	}
	// Opt-in restores exemption.
	app = okAppRT(CSRF(CSRFExemptAuthHeaders(true)))
	resp = app.Test(reqRT("POST", "/", map[string]string{"Authorization": "Bearer x"}))
	if resp.Status != 200 {
		t.Fatalf("opt-in exemption: %d", resp.Status)
	}
	// Origin mismatch rejected even with valid token.
	app = okAppRT(CSRF())
	resp = app.Test(reqRT("GET", "/", nil))
	cookie := resp.Headers["Set-Cookie"][0]
	token := strings.Split(strings.Split(cookie, ";")[0], "=")[1]
	r := reqRT("POST", "/", map[string]string{
		"Cookie": "vayu_csrf=" + token, "X-CSRF-Token": token,
		"Origin": "https://evil.test",
	})
	r.Host = "app.test"
	if resp := app.Test(r); resp.Status != 403 {
		t.Fatalf("origin mismatch: %d", resp.Status)
	}
	r = reqRT("POST", "/", map[string]string{
		"Cookie": "vayu_csrf=" + token, "X-CSRF-Token": token,
		"Origin": "https://app.test",
	})
	r.Host = "app.test"
	if resp := app.Test(r); resp.Status != 200 {
		t.Fatalf("same origin: %d", resp.Status)
	}
}

func TestBasicAuthMiddlewareHashedPassword(t *testing.T) {
	hash := vayu.HashPasswordPBKDF2("s3cret")
	app := okAppRT(BasicAuth(nil, BasicAuthHashedUsers(map[string]string{"alice": hash})))
	r := reqRT("GET", "/", nil)
	r.SetBasicAuth("alice", "s3cret")
	if resp := app.Test(r); resp.Status != 200 {
		t.Fatalf("hashed basicauth: %d", resp.Status)
	}
	r = reqRT("GET", "/", nil)
	r.SetBasicAuth("alice", "wrong")
	if resp := app.Test(r); resp.Status != 401 {
		t.Fatalf("wrong password: %d", resp.Status)
	}
	// pbkdf2 hash in plain Users map auto-detected.
	app = okAppRT(BasicAuth(map[string]string{"bob": hash}))
	r = reqRT("GET", "/", nil)
	r.SetBasicAuth("bob", "s3cret")
	if resp := app.Test(r); resp.Status != 200 {
		t.Fatalf("auto-detect hash: %d", resp.Status)
	}
}

func TestHTTPSignatureMiddlewareExtendedCoverage(t *testing.T) {
	app := okAppRT(HTTPSignature("key",
		HTTPSignatureRequireTimestamp(true),
		HTTPSignatureRequireNonce(true),
		HTTPSignatureRequireBodyDigest(true)))
	ts := time.Now().Unix()
	sig, digest := httpsignature.SignRequestExtended("key", "POST", "/", ts, "nonce-1", []byte("hello"))
	h := map[string]string{
		"Signature": sig, "X-Signature-Timestamp": strconv.FormatInt(ts, 10),
		"X-Signature-Nonce": "nonce-1", "X-Body-Digest": digest,
	}
	if resp := app.Test(reqRT("POST", "/", h)); resp.Status != 200 {
		t.Fatalf("extended signature: %d", resp.Status)
	}
	if resp := app.Test(reqRT("POST", "/", h)); resp.Status != 401 {
		t.Fatalf("replay not rejected: %d", resp.Status)
	}
	// Stale timestamp.
	old := ts - 3600
	sig, digest = httpsignature.SignRequestExtended("key", "POST", "/", old, "nonce-2", []byte("hello"))
	h = map[string]string{
		"Signature": sig, "X-Signature-Timestamp": strconv.FormatInt(old, 10),
		"X-Signature-Nonce": "nonce-2", "X-Body-Digest": digest,
	}
	if resp := app.Test(reqRT("POST", "/", h)); resp.Status != 401 {
		t.Fatalf("stale timestamp: %d", resp.Status)
	}
	// Legacy still works.
	app = okAppRT(HTTPSignature("key"))
	h = map[string]string{"Signature": SignRequest("key", "GET", "/")}
	if resp := app.Test(reqRT("GET", "/", h)); resp.Status != 200 {
		t.Fatalf("legacy signature: %d", resp.Status)
	}
}
