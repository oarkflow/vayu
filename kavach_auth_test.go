package vayu

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestKavachPBKDF2MalformedRejected(t *testing.T) {
	malformed := []string{
		"", "pbkdf2", "pbkdf2$600000$$", "pbkdf2$1000$c2FsdA$",
		"pbkdf2$0$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2$-1$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2$999999999$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2$abc$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2$1000$!!!notb64!!!$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2$1000$c2FsdHNhbHRzYWx0$!!!notb64!!!",
		"sha256$600000$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2$1000$c2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // short salt
	}
	for _, stored := range malformed {
		for _, pw := range []string{"", "password", "s3cret"} {
			if CheckPasswordPBKDF2(pw, stored) {
				t.Fatalf("malformed %q accepted password %q", stored, pw)
			}
		}
	}
	h := HashPasswordPBKDF2("s3cret")
	if !CheckPasswordPBKDF2("s3cret", h) || CheckPasswordPBKDF2("wrong", h) {
		t.Fatal("roundtrip failed")
	}
}

type failingStore struct{ Store }

func (failingStore) Set(string, []byte, time.Duration) error { return errors.New("disk full") }

func TestKavachSessionsHardenedSignedSecure(t *testing.T) {
	// Hardened without secret: unsigned session impossible.
	app := New(Config{Hardened: true})
	app.Use(app.Sessions(SessionConfig{}))
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	req, _ := http.NewRequest("GET", "/", nil)
	if resp := app.Test(req); resp.Status != 500 {
		t.Fatalf("hardened unsigned session: %d want 500", resp.Status)
	}
	// Hardened with AuthSecret: signed Secure __Host- cookie.
	app2 := New(Config{Hardened: true, AuthSecret: "session-secret-at-least-32-bytes-long"})
	app2.Use(app2.Sessions(SessionConfig{}))
	app2.Get("/", func(c Ctx) error { c.Sess().Set("x", 1); return c.SendString("ok") })
	resp := app2.Test(req)
	if resp.Status != 200 {
		t.Fatalf("hardened session: %d %s", resp.Status, resp.String())
	}
	cookies := strings.Join(resp.Headers["Set-Cookie"], ";")
	if !strings.Contains(cookies, "__Host-vayu_session=") || !strings.Contains(cookies, "Secure") {
		t.Fatalf("expected Secure __Host- cookie, got %q", cookies)
	}
	if n := sessionLockCount(); n != 0 {
		t.Fatalf("session locks leaked: %d", n)
	}
	// Save errors surfaced.
	app3 := New()
	app3.Use(app3.Sessions(SessionConfig{Store: failingStore{NewMemoryStore()}}))
	app3.Get("/", func(c Ctx) error { c.Sess().Set("x", 1); return c.SendString("ok") })
	if resp := app3.Test(req); resp.Status != 500 {
		t.Fatalf("save error swallowed: %d", resp.Status)
	}
}

func TestKavachWasmNonceNotBurnedByForgery(t *testing.T) {
	store := NewWasmSessionStore(time.Minute, "", "")
	curve := ecdh.P256()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sid, serverPubHex, err := store.Handshake(hex.EncodeToString(priv.PublicKey().Bytes()), "", "")
	if err != nil {
		t.Fatal(err)
	}
	serverPubBytes, _ := hex.DecodeString(serverPubHex)
	serverPub, err := curve.NewPublicKey(serverPubBytes)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := priv.ECDH(serverPub)
	if err != nil {
		t.Fatal(err)
	}
	key, err := DeriveCooperativeKey(shared, sid, "", "")
	if err != nil {
		t.Fatal(err)
	}
	app := New()
	app.Use(CooperativeClientAuth(WasmClientAuthConfig{Sessions: store, EncryptResponse: true}))
	app.Post("/api/orders", func(c Ctx) error { return c.SendString("ok") })

	send := func(nonce string, tamper bool) int {
		ts := fmt.Sprintf("%d", time.Now().Unix())
		body := []byte(`{"item":"x"}`)
		aad := CooperativeCanonical("POST", "example.com", "/api/orders", "q=1", "application/octet-stream", sid, ts, nonce, nil)
		cipher, err := CooperativeEncrypt(key, body, aad)
		if err != nil {
			t.Fatal(err)
		}
		sig := CooperativeSign(key, "POST", "example.com", "/api/orders", "q=1", "application/octet-stream", sid, ts, nonce, cipher)
		if tamper {
			cipher[0] ^= 1
		}
		req, _ := http.NewRequest("POST", "/api/orders?q=1", strings.NewReader(string(cipher)))
		req.Host = "example.com"
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Vayu-Client", "cooperative-v2")
		req.Header.Set("X-Vayu-Session", sid)
		req.Header.Set("X-Vayu-Timestamp", ts)
		req.Header.Set("X-Vayu-Nonce", nonce)
		req.Header.Set("X-Vayu-Signature", sig)
		req.Header.Set("X-Vayu-Encrypted", "aesgcm-v2")
		return app.Test(req).Status
	}
	nonce := "00112233445566778899aabbccddeeff"
	if c := send(nonce, true); c != 401 {
		t.Fatalf("forged: %d want 401", c)
	}
	if c := send(nonce, false); c != 200 {
		t.Fatalf("nonce burned by forgery: %d want 200", c)
	}
	if c := send(nonce, false); c != 409 {
		t.Fatalf("replay: %d want 409", c)
	}
	// Legacy protocol rejected by default.
	req, _ := http.NewRequest("POST", "/api/orders", strings.NewReader("x"))
	req.Header.Set("X-Vayu-Client", "wasm-v1")
	if resp := app.Test(req); resp.Status != 401 {
		t.Fatalf("legacy accepted: %d", resp.Status)
	}
}

func TestKavachWasmSecurityFailClosedAndDotfiles(t *testing.T) {
	app := New()
	app.Use(WasmSecurity(WasmSecurityConfig{})) // no module
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	req, _ := http.NewRequest("GET", "/", nil)
	if resp := app.Test(req); resp.Status == 200 {
		t.Fatal("WasmSecurity without module allowed request")
	}

	fsys := fstest.MapFS{
		"index.html": {Data: []byte("<html></html>")},
		".env":       {Data: []byte("SECRET=1")},
		"app.js":     {Data: []byte("console.log(1)")},
	}
	manifest, err := BuildStaticManifest(fsys, "", "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app2 := New()
	app2.MountStaticSecured("/", manifest)
	for _, p := range []string{"/.env", "/%2eenv"} {
		r, _ := http.NewRequest("GET", p, nil)
		resp := app2.Test(r)
		if strings.Contains(resp.String(), "SECRET=1") {
			t.Fatalf("dotfile served at %s", p)
		}
	}
}
