package vayu

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ---- DBSC ----

func TestDBSCRegisterRefreshViaApp(t *testing.T) {
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewDBSCManager(DBSCConfig{Secret: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	app := New(Config{DisableStartupMessage: true})
	mgr.MountDBSC(app, "/.well-known/dbsc")

	spki, _ := x509.MarshalPKIXPublicKey(&deviceKey.PublicKey)
	body, _ := json.Marshal(map[string]string{"user_id": "sujit", "public_key_spki": kavachB64(spki)})
	resp := app.Test(TestRequest("POST", "/.well-known/dbsc/register", string(body)))
	if resp.Status != 200 {
		t.Fatalf("register status %d body %s", resp.Status, resp.Body)
	}
	var reg DBSCRegistration
	if err := json.Unmarshal(resp.Body, &reg); err != nil || reg.SessionID == "" || reg.Challenge == "" {
		t.Fatalf("register response %s err %v", resp.Body, err)
	}
	cookies := resp.Headers["Set-Cookie"]
	if len(cookies) == 0 || !strings.Contains(cookies[0], "HttpOnly") {
		t.Fatalf("bound cookie not set: %v", resp.Headers)
	}
	cookieVal := strings.SplitN(strings.SplitN(cookies[0], ";", 2)[0], "=", 2)[1]
	// Cookie value may be URL-escaped by SetCookieOpts; unescape dots are fine.
	if binding, ok := mgr.ValidateCookie(cookieVal); !ok || binding.UserID != "sujit" {
		t.Fatalf("cookie does not validate: %+v %v (cookie %q)", binding, ok, cookieVal)
	}

	sign := func(challenge string) string {
		digest := sha256.Sum256(DBSCChallengeMessage(reg.SessionID, challenge))
		sig, err := ecdsa.SignASN1(rand.Reader, deviceKey, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return kavachB64(sig)
	}
	refresh := func(sig string) *TestResponse {
		b, _ := json.Marshal(map[string]string{"session_id": reg.SessionID, "signature": sig})
		req := TestRequest("POST", "/.well-known/dbsc/refresh", string(b))
		req.AddCookie(&http.Cookie{Name: mgr.cfg.CookieName, Value: cookieVal})
		return app.Test(req)
	}
	// Wrong signature (signed different challenge) rejected.
	if r := refresh(sign("not-the-challenge")); r.Status != 401 {
		t.Fatalf("bad-signature refresh status %d", r.Status)
	}
	// Correct device signature refreshes and rotates the challenge.
	r := refresh(sign(reg.Challenge))
	if r.Status != 200 {
		t.Fatalf("refresh status %d body %s", r.Status, r.Body)
	}
	var reg2 DBSCRegistration
	if err := json.Unmarshal(r.Body, &reg2); err != nil || reg2.Challenge == reg.Challenge {
		t.Fatalf("challenge not rotated: %s", r.Body)
	}
	// Replay of the old signature now fails (challenge rotated).
	if r := refresh(sign(reg.Challenge)); r.Status != 401 {
		t.Fatalf("replayed refresh status %d", r.Status)
	}
	binding, ok := mgr.Binding(reg.SessionID)
	if !ok || binding.RefreshCount != 1 || binding.DeviceThumbprint == "" {
		t.Fatalf("binding record wrong: %+v", binding)
	}
}

// ---- Passkey attestation ----

// minimal CBOR encoder for test fixtures
func cborEnc(v any) []byte {
	switch t := v.(type) {
	case int:
		if t >= 0 {
			return cborHead(0, uint64(t))
		}
		return cborHead(1, uint64(-1-t))
	case string:
		return append(cborHead(3, uint64(len(t))), t...)
	case []byte:
		return append(cborHead(2, uint64(len(t))), t...)
	case []any:
		out := cborHead(4, uint64(len(t)))
		for _, e := range t {
			out = append(out, cborEnc(e)...)
		}
		return out
	case map[any]any:
		out := cborHead(5, uint64(len(t)))
		// deterministic-ish: caller uses small maps; sort by encoded key
		type kv struct{ k, v []byte }
		var pairs []kv
		for k, val := range t {
			pairs = append(pairs, kv{cborEnc(k), cborEnc(val)})
		}
		for i := 0; i < len(pairs); i++ {
			for j := i + 1; j < len(pairs); j++ {
				if bytes.Compare(pairs[j].k, pairs[i].k) < 0 {
					pairs[i], pairs[j] = pairs[j], pairs[i]
				}
			}
		}
		for _, p := range pairs {
			out = append(out, p.k...)
			out = append(out, p.v...)
		}
		return out
	}
	panic("unsupported fixture type")
}
func cborHead(major byte, arg uint64) []byte {
	switch {
	case arg < 24:
		return []byte{major<<5 | byte(arg)}
	case arg < 256:
		return []byte{major<<5 | 24, byte(arg)}
	case arg < 65536:
		return []byte{major<<5 | 25, byte(arg >> 8), byte(arg)}
	default:
		b := make([]byte, 9)
		b[0] = major<<5 | 27
		binary.BigEndian.PutUint64(b[1:], arg)
		return b
	}
}

func attestationFixture(t *testing.T) (credKey *ecdsa.PrivateKey, credID, authData, clientData []byte) {
	t.Helper()
	credKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID = []byte("credential-id-123")
	rpHash := sha256.Sum256([]byte("example.com"))
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x01|0x04|0x40) // UP|UV|AT
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], 5)
	authData = append(authData, counter[:]...)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, credID...)
	x := make([]byte, 32)
	y := make([]byte, 32)
	credKey.PublicKey.X.FillBytes(x)
	credKey.PublicKey.Y.FillBytes(y)
	cose := map[any]any{1: 2, 3: -7, -1: 1, -2: x, -3: y}
	authData = append(authData, cborEnc(cose)...)
	clientData = []byte(`{"type":"webauthn.create","challenge":"Y2hhbGxlbmdl","origin":"https://example.com","crossOrigin":false}`)
	return credKey, credID, authData, clientData
}

func attObj(format string, attStmt map[any]any, authData []byte) []byte {
	return cborEnc(map[any]any{"fmt": format, "attStmt": attStmt, "authData": authData})
}

func TestPasskeyAttestationFormats(t *testing.T) {
	credKey, credID, authData, clientData := attestationFixture(t)
	opts := AttestationOptions{ExpectedChallenge: "Y2hhbGxlbmdl", RequireUserVerified: true}

	// none
	res, err := VerifyPasskeyAttestation(attObj("none", map[any]any{}, authData), clientData, "https://example.com", "example.com", opts)
	if err != nil || res.Trust != "none" || !bytes.Equal(res.CredentialID, credID) || res.Counter != 5 {
		t.Fatalf("none attestation: %+v err %v", res, err)
	}

	// packed self-attestation
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, credKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	res, err = VerifyPasskeyAttestation(attObj("packed", map[any]any{"alg": -7, "sig": sig}, authData), clientData, "https://example.com", "example.com", opts)
	if err != nil || res.Trust != "self" {
		t.Fatalf("packed self: %+v err %v", res, err)
	}
	// tampered signature rejected
	badSig := append([]byte{}, sig...)
	badSig[len(badSig)-1] ^= 1
	if _, err := VerifyPasskeyAttestation(attObj("packed", map[any]any{"alg": -7, "sig": badSig}, authData), clientData, "https://example.com", "example.com", opts); err == nil {
		t.Fatal("tampered packed signature accepted")
	}

	// packed x5c + fido-u2f with a real CA chain
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Attestation CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Authenticator"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	x5cOpts := opts
	x5cOpts.TrustedRoots = roots

	leafSig, _ := ecdsa.SignASN1(rand.Reader, leafKey, digest[:])
	res, err = VerifyPasskeyAttestation(
		attObj("packed", map[any]any{"alg": -7, "sig": leafSig, "x5c": []any{leafDER}}, authData),
		clientData, "https://example.com", "example.com", x5cOpts)
	if err != nil || res.Trust != "x5c-chain-verified" {
		t.Fatalf("packed x5c: %+v err %v", res, err)
	}
	// x5c without roots and without explicit opt-in must fail closed.
	if _, err := VerifyPasskeyAttestation(
		attObj("packed", map[any]any{"alg": -7, "sig": leafSig, "x5c": []any{leafDER}}, authData),
		clientData, "https://example.com", "example.com", opts); err == nil {
		t.Fatal("x5c accepted without trusted roots")
	}

	// fido-u2f
	rpHash := sha256.Sum256([]byte("example.com"))
	point := elliptic.Marshal(elliptic.P256(), credKey.PublicKey.X, credKey.PublicKey.Y)
	msg := append([]byte{0}, rpHash[:]...)
	msg = append(msg, clientHash[:]...)
	msg = append(msg, credID...)
	msg = append(msg, point...)
	u2fDigest := sha256.Sum256(msg)
	u2fSig, _ := ecdsa.SignASN1(rand.Reader, leafKey, u2fDigest[:])
	res, err = VerifyPasskeyAttestation(
		attObj("fido-u2f", map[any]any{"sig": u2fSig, "x5c": []any{leafDER}}, authData),
		clientData, "https://example.com", "example.com", x5cOpts)
	if err != nil || res.Format != "fido-u2f" {
		t.Fatalf("fido-u2f: %+v err %v", res, err)
	}

	// unsupported format + wrong origin rejected, labelled
	if _, err := VerifyPasskeyAttestation(attObj("tpm", map[any]any{}, authData), clientData, "https://example.com", "example.com", opts); err == nil ||
		!strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("tpm format not labelled unsupported: %v", err)
	}
	if _, err := VerifyPasskeyAttestation(attObj("none", map[any]any{}, authData), clientData, "https://evil.example", "example.com", opts); err == nil {
		t.Fatal("wrong origin accepted")
	}

	// Register into PasskeyStore and verify an assertion against it.
	store := NewPasskeyStore()
	if _, err := RegisterAttestedPasskey(store, "sujit", attObj("none", map[any]any{}, authData), clientData, "https://example.com", "example.com", opts); err != nil {
		t.Fatal(err)
	}
	challenge := store.ChallengeFor("sujit")
	assertClient := []byte(`{"type":"webauthn.get","challenge":"` + challenge + `","origin":"https://example.com","crossOrigin":false}`)
	assertAuth := append(append([]byte{}, rpHash[:]...), 0x01|0x04, 0, 0, 0, 6)
	ah := sha256.Sum256(assertClient)
	ad := sha256.Sum256(append(append([]byte{}, assertAuth...), ah[:]...))
	asig, _ := ecdsa.SignASN1(rand.Reader, credKey, ad[:])
	if !store.VerifyWebAuthnAssertion(kavachB64(credID), assertAuth, assertClient, asig, "https://example.com", "example.com") {
		t.Fatal("assertion against attestation-registered credential failed")
	}
}

// ---- Privacy Pass ----

func TestPrivacyPassIssueRedeemOnce(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewPrivacyPassIssuer(issuerKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	origin := NewPrivacyPassOrigin(issuer.PublicKey(), PrivacyPassOriginConfig{Context: "example.com"})

	state, blinded, err := BlindPrivacyPassToken(issuer.PublicKey(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Unlinkability structure: blinded request does not contain the
	// token input, and re-blinding the same input differs (fresh r).
	if bytes.Contains(blinded, state.input) || bytes.Contains(blinded, state.input[:32]) {
		t.Fatal("blinded request leaks token input")
	}
	state2, blinded2, err := BlindPrivacyPassToken(issuer.PublicKey(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	_ = state2
	if bytes.Equal(blinded, blinded2) {
		t.Fatal("two blinded requests identical")
	}

	blindSig, err := issuer.Issue(blinded)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := state.Finalize(blindSig)
	if err != nil {
		t.Fatal(err)
	}
	if err := origin.Redeem(tok); err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	if err := origin.Redeem(tok); !errors.Is(err, ErrPrivacyPassDoubleSpend) {
		t.Fatalf("second redeem err = %v, want double-spend", err)
	}
	// Wrong-context token rejected.
	st3, bl3, _ := BlindPrivacyPassToken(issuer.PublicKey(), "other.example")
	bs3, _ := issuer.Issue(bl3)
	tok3, _ := st3.Finalize(bs3)
	if err := origin.Redeem(tok3); err == nil {
		t.Fatal("wrong-context token redeemed")
	}
	// Forged signature rejected.
	forged := *tok
	forged.Input = kavachB64(append(bytes.Repeat([]byte{9}, 32), "example.com"...))
	if err := origin.Redeem(&forged); err == nil {
		t.Fatal("forged token redeemed")
	}
}

// ---- OHTTP ----

func TestOHTTPRelayGatewayEndToEnd(t *testing.T) {
	gateway, err := NewOHTTPGateway(1, nil, func(req *OHTTPRequest) (*OHTTPResponse, error) {
		if req.Method != "POST" || req.Path != "/telemetry" {
			t.Errorf("gateway saw %s %s", req.Method, req.Path)
		}
		return &OHTTPResponse{Status: 201, Headers: map[string]string{"x-echo": req.Headers["x-test"]},
			Body: append([]byte("got:"), req.Body...)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Gateway over real HTTP; relay forwards opaque bytes to it.
	gwServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 0, 4096)
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			body = append(body, buf[:n]...)
			if err != nil {
				break
			}
		}
		out, err := gateway.Handle(body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write(out)
	}))
	defer gwServer.Close()

	var relaySaw []byte
	relay := &OHTTPRelay{Forward: func(ctx context.Context, encapsulated []byte) ([]byte, error) {
		relaySaw = append([]byte{}, encapsulated...)
		inner := &OHTTPRelay{GatewayURL: gwServer.URL}
		return inner.ForwardBytes(ctx, encapsulated)
	}}

	client := &OHTTPClient{KeyID: 1, GatewayPK: gateway.PublicKeyBytes()}
	encapsulated, state, err := client.Encapsulate(&OHTTPRequest{
		Method: "POST", Authority: "api.example.com", Path: "/telemetry",
		Headers: map[string]string{"x-test": "yes"}, Body: []byte("secret-payload-123"),
	})
	if err != nil {
		t.Fatal(err)
	}
	encResp, err := relay.ForwardBytes(context.Background(), encapsulated)
	if err != nil {
		t.Fatal(err)
	}
	// Relay cannot read: neither request nor response plaintext appears
	// in what the relay handled.
	for _, needle := range []string{"/telemetry", "secret-payload-123", "api.example.com", "got:"} {
		if bytes.Contains(relaySaw, []byte(needle)) || bytes.Contains(encResp, []byte(needle)) {
			t.Fatalf("relay-visible bytes leak %q", needle)
		}
	}
	resp, err := state.DecapsulateResponse(encResp)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 201 || string(resp.Body) != "got:secret-payload-123" || resp.Headers["x-echo"] != "yes" {
		t.Fatalf("response wrong: %+v body %s", resp, resp.Body)
	}
	// Tampered encapsulated request fails at the gateway.
	tampered := append([]byte{}, encapsulated...)
	tampered[len(tampered)-1] ^= 1
	if _, err := gateway.Handle(tampered); err == nil {
		t.Fatal("tampered OHTTP request accepted")
	}
	// Key config publishes via ledger trust root.
	ledger, err := NewTransparencyLedger(LedgerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.PublishTrustRoot(TrustRootOHTTP, "gw1", gateway.KeyConfig()); err != nil {
		t.Fatal(err)
	}
	kc, _, ok := ledger.LookupTrustRoot(TrustRootOHTTP, "gw1")
	if !ok || !bytes.Equal(kc, gateway.KeyConfig()) {
		t.Fatal("OHTTP key config trust-root roundtrip failed")
	}
}
