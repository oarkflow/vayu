package mw_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/apikey"
	"github.com/oarkflow/vayu/mw/deviceauth"
	"github.com/oarkflow/vayu/mw/jwtauth"
	"github.com/oarkflow/vayu/mw/oidc"
	"github.com/oarkflow/vayu/mw/policy"
	"github.com/oarkflow/vayu/mw/tenant"
	"github.com/oarkflow/vayu/mw/totp"
)

const kavachSecret = "kavach-test-secret-at-least-32-bytes!"

func TestKavachTOTPReplayAndEmpty(t *testing.T) {
	secret := totp.TOTPSecret()
	code := totp.TOTPCode(secret)
	if code == "" {
		t.Fatal("no code")
	}
	v := totp.NewVerifier(totp.Config{})
	if v.Verify(secret, "") {
		t.Fatal("empty code accepted")
	}
	if v.Verify("!!!not-base32!!!", "") {
		t.Fatal("invalid secret + empty code accepted")
	}
	if v.Verify("", code) {
		t.Fatal("empty secret accepted")
	}
	if !v.Verify(secret, code) {
		t.Fatal("valid code rejected")
	}
	if v.Verify(secret, code) {
		t.Fatal("replayed code accepted")
	}
}

func TestKavachJWTRequiredClaimsAndRotation(t *testing.T) {
	// Missing exp: craft manually signed token without exp via ttl=0 refusal.
	if _, err := jwtauth.JWTSign(kavachSecret, vayu.Map{"sub": "u1"}, 0); err == nil {
		t.Fatal("non-expiring token minted")
	}
	noExp, err := jwtauth.JWTSign(kavachSecret, vayu.Map{"sub": "u1", "exp": float64(time.Now().Add(time.Hour).Unix())}, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = noExp
	// Token with exp but no iss/aud/sub must fail when required.
	tok, err := jwtauth.JWTSign(kavachSecret, vayu.Map{"sub": "u1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	opts := jwtauth.VerifyOptions{Issuer: "https://issuer.example", Audience: "api", RequireSubject: true}
	if _, err := jwtauth.JWTVerifyWithOptions(kavachSecret, tok, opts); err == nil {
		t.Fatal("missing iss/aud accepted")
	}
	good, _ := jwtauth.JWTSign(kavachSecret, vayu.Map{
		"sub": "u1", "iss": "https://issuer.example", "aud": "api",
	}, time.Hour)
	if _, err := jwtauth.JWTVerifyWithOptions(kavachSecret, good, opts); err != nil {
		t.Fatalf("good token rejected: %v", err)
	}
	// Short secret refused.
	if _, err := jwtauth.JWTSign("short", vayu.Map{"sub": "u1"}, time.Hour); err == nil {
		t.Fatal("short HS256 secret accepted")
	}
	// kid rotation: old + new keys verify, retired/unknown kid fails.
	oldKey := "old-rotation-secret-at-least-32-bytes"
	newKey := "new-rotation-secret-at-least-32-bytes"
	oldTok, _ := jwtauth.JWTSignWithKID(oldKey, "2025", vayu.Map{"sub": "u1"}, time.Hour)
	newTok, _ := jwtauth.JWTSignWithKID(newKey, "2026", vayu.Map{"sub": "u1"}, time.Hour)
	keys := jwtauth.KeySet{"2025": oldKey, "2026": newKey}
	for _, tk := range []string{oldTok, newTok} {
		if _, err := jwtauth.JWTVerifyWithOptions("", tk, jwtauth.VerifyOptions{Keys: keys}); err != nil {
			t.Fatalf("rotation token rejected: %v", err)
		}
	}
	delete(keys, "2025")
	if _, err := jwtauth.JWTVerifyWithOptions("", oldTok, jwtauth.VerifyOptions{Keys: keys}); err == nil {
		t.Fatal("retired kid accepted")
	}
	// No kid with key set fails; alg none fails.
	if _, err := jwtauth.JWTVerifyWithOptions("", tok, jwtauth.VerifyOptions{Keys: keys}); err == nil {
		t.Fatal("kid-less token accepted against key set")
	}
	parts := strings.Split(good, ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "." + parts[2]
	if _, err := jwtauth.JWTVerify(kavachSecret, none); err == nil {
		t.Fatal("alg none accepted")
	}
	// MaxAge.
	old, _ := jwtauth.JWTSign(kavachSecret, vayu.Map{
		"sub": "u1", "iat": time.Now().Add(-2 * time.Hour).Unix(),
	}, time.Hour)
	if _, err := jwtauth.JWTVerifyWithOptions(kavachSecret, old, jwtauth.VerifyOptions{MaxAge: time.Hour}); err == nil {
		t.Fatal("over-age token accepted")
	}
}

func TestKavachTenantHeaderSpoofIgnored(t *testing.T) {
	app := vayu.New()
	app.Use(jwtauth.New(kavachSecret))
	app.Use(tenant.New(tenant.Required(true)))
	app.Get("/", func(c vayu.Ctx) error { return c.SendString(c.Locals("tenant").(string)) })
	tok, _ := jwtauth.JWTSign(kavachSecret, vayu.Map{"sub": "u1", "tenant": "acme"}, time.Hour)
	req, _ := http.NewRequest("GET", "/?tenant=evil", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Tenant-ID", "evil")
	resp := app.Test(req)
	if resp.Status != 200 || resp.String() != "acme" {
		t.Fatalf("spoofed tenant won: %d %q", resp.Status, resp.String())
	}
	// No tenant claim + spoofed header + required => denied.
	tok2, _ := jwtauth.JWTSign(kavachSecret, vayu.Map{"sub": "u2"}, time.Hour)
	req2, _ := http.NewRequest("GET", "/", nil)
	req2.Header.Set("Authorization", "Bearer "+tok2)
	req2.Header.Set("X-Tenant-ID", "evil")
	if resp := app.Test(req2); resp.Status == 200 {
		t.Fatal("header-only tenant accepted")
	}
}

func TestKavachNilPolicyDenies(t *testing.T) {
	app := vayu.New()
	app.Use(policy.New(nil))
	app.Get("/", ok)
	if c := do(app, "GET", "/", "", nil); c != 403 {
		t.Fatalf("nil policy: %d want 403", c)
	}
	app2 := vayu.New()
	app2.Use(policy.Rule(""))
	app2.Get("/", ok)
	if c := do(app2, "GET", "/", "", nil); c != 403 {
		t.Fatalf("empty rule: %d want 403", c)
	}
}

func TestKavachSignedDeviceAuth(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	app := vayu.New()
	app.Use(deviceauth.NewSigned(deviceauth.Config{Keys: map[string]ed25519.PublicKey{"dev1": pub}}))
	app.Post("/x", ok)
	body := []byte(`{"a":1}`)
	h := deviceauth.Sign(priv, "dev1", "POST", "/x", body)
	if c := do(app, "POST", "/x", string(body), h); c != 200 {
		t.Fatalf("signed device: %d", c)
	}
	if c := do(app, "POST", "/x", string(body), h); c != 409 {
		t.Fatalf("replay: %d want 409", c)
	}
	h2 := deviceauth.Sign(priv, "dev1", "POST", "/x", body)
	if c := do(app, "POST", "/x", `{"a":2}`, h2); c != 401 {
		t.Fatalf("tampered body: %d want 401", c)
	}
	// Forged attempt must not burn nonce.
	if c := do(app, "POST", "/x", string(body), h2); c != 200 {
		t.Fatalf("nonce burned by forgery: %d", c)
	}
	if c := do(app, "POST", "/x", string(body), map[string]string{"X-Device-Id": "dev1"}); c != 401 {
		t.Fatalf("header-only: %d want 401", c)
	}
}

func TestKavachAPIKeyExpiryScopesRotation(t *testing.T) {
	st := apikey.NewAPIKeyStore()
	key, _ := st.CreateWithOptions("alice", apikey.CreateOptions{Scopes: []string{"read"}, TTL: time.Hour})
	if _, ok := st.VerifyScoped(key, "read"); !ok {
		t.Fatal("scoped verify failed")
	}
	if _, ok := st.VerifyScoped(key, "write"); ok {
		t.Fatal("missing scope accepted")
	}
	expired, _ := st.CreateWithOptions("bob", apikey.CreateOptions{ExpiresAt: time.Now().Add(-time.Minute)})
	if _, ok := st.Verify(expired); ok {
		t.Fatal("expired key accepted")
	}
	newKey, ok := st.Rotate(key, 0)
	if !ok || newKey == "" || newKey == key {
		t.Fatal("rotation failed")
	}
	if _, ok := st.Verify(key); ok {
		t.Fatal("old key still valid after immediate rotation")
	}
	if rec, ok := st.VerifyScoped(newKey, "read"); !ok || rec.Owner != "alice" {
		t.Fatal("rotated key invalid")
	}
}

func TestKavachOIDCDiscoveryHonest(t *testing.T) {
	app := vayu.New()
	oidc.MountOIDCDiscovery(app, "https://issuer.example")
	req, _ := http.NewRequest("GET", "/.well-known/openid-configuration", nil)
	resp := app.Test(req)
	body := resp.String()
	if strings.Contains(body, "/oauth/authorize") || strings.Contains(body, "token_endpoint") {
		t.Fatalf("fictional endpoints advertised: %s", body)
	}
	if !strings.Contains(body, "issuer.example") {
		t.Fatalf("issuer missing: %s", body)
	}
}
