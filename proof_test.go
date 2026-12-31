package vayu

// Kavach P2 tests: transport profile, ECH, OCSP, SPIFFE, 0-RTT policy,
// RFC 9421/9530 proof, JWT/JWKS, DPoP. Self-consistency + tamper
// tests; no RFC 9421 Appendix B vector is asserted (see proof.go).

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// --- cert helpers -----------------------------------------------------------

func testCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

var testSerial int64 = 100

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, tmpl *x509.Certificate) (tls.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testSerial++
	tmpl.SerialNumber = big.NewInt(testSerial)
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	}
	if tmpl.KeyUsage == 0 {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key, Leaf: leaf}, leaf, key
}

func testServerCert(t *testing.T, dns ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	ca, caKey := testCA(t, "test-ca")
	cert, _, _ := testLeaf(t, ca, caKey, &x509.Certificate{
		Subject: pkix.Name{CommonName: dns[0]}, DNSNames: dns,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return cert, ca
}

// tlsHandshakePair runs one real TLS handshake over loopback TCP and
// returns both connection states.
func tlsHandshakePair(t *testing.T, serverCfg, clientCfg *tls.Config) (tls.ConnectionState, tls.ConnectionState, error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type result struct {
		state tls.ConnectionState
		err   error
	}
	serverCh := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverCh <- result{err: err}
			return
		}
		defer conn.Close()
		tc := conn.(*tls.Conn)
		err = tc.Handshake()
		serverCh <- result{tc.ConnectionState(), err}
		if err == nil {
			buf := make([]byte, 1)
			_, _ = tc.Read(buf) // hold open until client closes
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		<-serverCh
		return tls.ConnectionState{}, tls.ConnectionState{}, err
	}
	clientState := conn.ConnectionState()
	conn.Close()
	srv := <-serverCh
	return srv.state, clientState, srv.err
}

// --- transport profile ------------------------------------------------------

func TestSecurityProfileTLS13OnlyCurveNil(t *testing.T) {
	cert, _ := testServerCert(t, "example.com")
	profile, err := NewSecurityProfile(WithCertificates(cert))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := profile.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("secure profile must be TLS1.3-only, got min=%#x max=%#x", cfg.MinVersion, cfg.MaxVersion)
	}
	if cfg.CurvePreferences != nil {
		t.Fatalf("CurvePreferences must stay nil (PQ inherited), got %v", cfg.CurvePreferences)
	}
	// A struct-filled profile trying to allow TLS 1.2 fails closed.
	bad := SecurityProfile{minVersion: tls.VersionTLS12}
	if err := bad.Validate(); err == nil {
		t.Fatal("TLS1.2 secure profile must fail validation")
	}
	// ApplyTo rejects pinned curves / insecure / downgrade floors.
	if _, err := profile.ApplyTo(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		t.Fatal("pinned CurvePreferences must be rejected")
	}
	if _, err := profile.ApplyTo(&tls.Config{InsecureSkipVerify: true}); err == nil {
		t.Fatal("InsecureSkipVerify must be rejected")
	}
	if _, err := profile.ApplyTo(&tls.Config{MinVersion: tls.VersionTLS12}); err == nil {
		t.Fatal("TLS1.2 floor must be rejected on secure profile")
	}
}

func TestLegacyTLSListenerExplicit(t *testing.T) {
	cert, _ := testServerCert(t, "example.com")
	legacy, err := NewLegacyTLSListener("127.0.0.1:0", WithCertificates(cert))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := legacy.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("legacy min = %#x, want TLS1.2", cfg.MinVersion)
	}
	if cfg.CurvePreferences != nil {
		t.Fatal("legacy CurvePreferences must stay nil")
	}
	if _, err := NewLegacyTLSListener("127.0.0.1:0", WithRequirePQ()); err == nil {
		t.Fatal("RequirePQ on legacy listener must fail")
	}
	ring, err := NewECHKeyRing("public.example.com", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewLegacyTLSListener("127.0.0.1:0", WithECH(ring)); err == nil {
		t.Fatal("ECH on legacy listener must fail")
	}
	// Legacy profile cannot sneak onto the secure listener.
	app := New()
	if err := app.StartSecureTLSListener("127.0.0.1:0", legacy.Profile); err == nil {
		t.Fatal("legacy profile on secure listener must fail")
	}
}

func TestNegotiationTelemetryDowngradeAndPQ(t *testing.T) {
	tel := NewNegotiationTelemetry()
	alerts := tel.Record(tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519})
	if len(alerts) != 1 || alerts[0].Reason != "tls-version" {
		t.Fatalf("TLS1.2 alerts = %+v", alerts)
	}
	alerts = tel.Record(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519})
	if len(alerts) != 1 || alerts[0].Reason != "non-pq-kex" {
		t.Fatalf("classical TLS1.3 alerts = %+v", alerts)
	}
	alerts = tel.Record(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, ECHAccepted: true})
	if len(alerts) != 0 {
		t.Fatalf("PQ TLS1.3 alerts = %+v", alerts)
	}
	total, pq, downgraded, _ := tel.Totals()
	if total != 3 || pq != 1 || downgraded != 1 {
		t.Fatalf("totals = %d/%d/%d", total, pq, downgraded)
	}
	if share := tel.PQShare(); share < 0.33 || share > 0.34 {
		t.Fatalf("PQShare = %v", share)
	}
	if len(tel.Snapshot()) != 3 {
		t.Fatalf("snapshot buckets = %+v", tel.Snapshot())
	}
}

func TestProfileHandshakeTelemetryAndChannelBinding(t *testing.T) {
	cert, ca := testServerCert(t, "example.com")
	tel := NewNegotiationTelemetry()
	var alertCount int
	profile, err := NewSecurityProfile(
		WithCertificates(cert),
		WithNegotiationTelemetry(tel, func(NegotiationAlert) { alertCount++ }),
	)
	if err != nil {
		t.Fatal(err)
	}
	serverCfg, err := profile.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	clientCfg := &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS13}
	serverState, clientState, err := tlsHandshakePair(t, serverCfg, clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	if serverState.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %#x", serverState.Version)
	}
	total, _, _, _ := tel.Totals()
	if total != 1 {
		t.Fatalf("telemetry total = %d", total)
	}
	// Channel binding: both ends equal, next connection differs.
	sb, err := ChannelBindingFromState(&serverState)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := ChannelBindingFromState(&clientState)
	if err != nil {
		t.Fatal(err)
	}
	if string(sb) != string(cb) {
		t.Fatal("channel binding differs between ends of same connection")
	}
	_, clientState2, err := tlsHandshakePair(t, serverCfg, clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	cb2, err := ChannelBindingFromState(&clientState2)
	if err != nil {
		t.Fatal(err)
	}
	if string(cb) == string(cb2) {
		t.Fatal("channel binding must differ across connections")
	}
	// Fail closed without TLS.
	if _, err := ChannelBindingFromState(nil); err == nil {
		t.Fatal("nil state must fail")
	}
	_ = alertCount
}

func TestRequirePQRejectsClassical(t *testing.T) {
	cert, ca := testServerCert(t, "example.com")
	profile, err := NewSecurityProfile(WithCertificates(cert), WithRequirePQ())
	if err != nil {
		t.Fatal(err)
	}
	serverCfg, _ := profile.TLSConfig()
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	classical := &tls.Config{RootCAs: pool, ServerName: "example.com",
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	if _, _, err := tlsHandshakePair(t, serverCfg, classical); err == nil {
		t.Fatal("RequirePQ must reject classical-only client")
	}
}

// --- ECH --------------------------------------------------------------------

func TestECHGenerateRotateDNSAndHandshake(t *testing.T) {
	ring, err := NewECHKeyRing("public.example.com", 2)
	if err != nil {
		t.Fatal(err)
	}
	first := ring.Current()
	record, err := ring.DNSHTTPSRecord("example.com", 300, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(record, "HTTPS 1 .") || !strings.Contains(record, `ech="`) ||
		!strings.Contains(record, base64.StdEncoding.EncodeToString(first.ConfigList)) {
		t.Fatalf("DNS record = %s", record)
	}
	second, err := ring.Rotate("public.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ring.Current() != second || len(ring.Keys()) != 2 {
		t.Fatal("rotation must keep previous key")
	}
	if _, err := ring.Rotate("public.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(ring.Keys()) != 2 {
		t.Fatal("ring must bound retained keys")
	}
	if _, err := GenerateECHKey("bad name", 1); err == nil {
		t.Fatal("invalid public name must fail")
	}

	// Real ECH handshake against the generated config: this proves the
	// HPKE/ECHConfig encoding crypto/tls accepts.
	cert, ca := testServerCert(t, "inner.example.com", "public.example.com")
	profile, err := NewSecurityProfile(WithCertificates(cert), WithECH(ring))
	if err != nil {
		t.Fatal(err)
	}
	serverCfg, err := profile.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	clientCfg := &tls.Config{
		RootCAs: pool, ServerName: "inner.example.com", MinVersion: tls.VersionTLS13,
		EncryptedClientHelloConfigList: ring.ConfigList(),
	}
	_, clientState, err := tlsHandshakePair(t, serverCfg, clientCfg)
	if err != nil {
		t.Fatalf("ECH handshake: %v", err)
	}
	if !clientState.ECHAccepted {
		t.Fatal("client reports ECH not accepted")
	}
}

// --- OCSP -------------------------------------------------------------------

func TestOCSPStaplerFakeFetcher(t *testing.T) {
	ca, caKey := testCA(t, "ocsp-ca")
	cert, leaf, _ := testLeaf(t, ca, caKey, &x509.Certificate{
		Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	_ = leaf
	calls := 0
	fetcher := OCSPFetcherFunc(func(ctx context.Context, leaf, issuer *x509.Certificate) ([]byte, time.Time, error) {
		calls++
		if calls == 2 {
			return nil, time.Time{}, errors.New("responder down")
		}
		return []byte("fake-staple"), time.Now().Add(time.Hour), nil
	})
	stapler, err := NewOCSPStapler(cert, ca, fetcher)
	if err != nil {
		t.Fatal(err)
	}
	if stapler.Staple() != nil {
		t.Fatal("no staple before refresh")
	}
	if err := stapler.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(stapler.Staple()) != "fake-staple" {
		t.Fatal("staple not cached")
	}
	// Failure keeps last good staple.
	if err := stapler.Refresh(context.Background()); err == nil {
		t.Fatal("expected refresh error")
	}
	if string(stapler.Staple()) != "fake-staple" {
		t.Fatal("failed refresh must keep last good staple")
	}
	// GetCertificate serves stapled cert for matching SNI.
	getCert := stapler.WrapGetCertificate(nil, nil)
	served, err := getCert(&tls.ClientHelloInfo{ServerName: "example.com"})
	if err != nil || string(served.OCSPStaple) != "fake-staple" {
		t.Fatalf("served staple = %q err=%v", served.OCSPStaple, err)
	}
	// Expired staple is dropped, never served stale.
	stapler.mu.Lock()
	stapler.nextUpdate = time.Now().Add(-time.Minute)
	stapler.mu.Unlock()
	if stapler.Staple() != nil {
		t.Fatal("expired staple must be dropped")
	}
	// Background loop fetches and stops on ctx cancel.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { stapler.Start(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for stapler.Staple() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if stapler.Staple() == nil {
		t.Fatal("background loop did not refresh")
	}
}

func TestVerifyOCSPResponseLocalResponder(t *testing.T) {
	ca, caKey := testCA(t, "ocsp-ca2")
	_, leaf, _ := testLeaf(t, ca, caKey, &x509.Certificate{
		Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"},
		OCSPServer: []string{"http://127.0.0.1/ocsp"},
	})
	// Delegated responder cert with OCSP-signing EKU.
	_, responder, responderKey := testLeaf(t, ca, caKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "ocsp-responder"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
	})
	build := func(statusTag int, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) []byte {
		nameHash := issuerKeyHash(ca) // placeholder replaced below
		_ = nameHash
		subjectHash := sha1Of(ca.RawSubject)
		single := ocspSingleResponse{
			CertID: ocspCertID{
				HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.RawValue{Tag: 5}},
				NameHash:      subjectHash, KeyHash: func() []byte { h := issuerKeyHash(ca); return h[:] }(),
				SerialNumber: leaf.SerialNumber,
			},
			Status:     asn1.RawValue{Class: 2, Tag: statusTag, Bytes: []byte{0x05, 0x00}},
			ThisUpdate: time.Now().Add(-time.Minute),
			NextUpdate: time.Now().Add(24 * time.Hour),
		}
		tbs := ocspTBSResponse{
			Responder:  asn1.RawValue{Class: 2, Tag: 2, Bytes: func() []byte { h := issuerKeyHash(signer); return h[:] }()},
			ProducedAt: time.Now(),
			Responses:  []ocspSingleResponse{single},
		}
		tbsDER, err := asn1.Marshal(tbs)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256Of(tbsDER)
		r, s, err := ecdsa.Sign(rand.Reader, signerKey, digest)
		if err != nil {
			t.Fatal(err)
		}
		sigDER, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		basic := ocspBasicResponse{
			TBSResponseData:    asn1.RawValue{FullBytes: tbsDER},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
			Signature:          asn1.BitString{Bytes: sigDER, BitLength: len(sigDER) * 8},
			Certs:              []asn1.RawValue{{FullBytes: responder.Raw}},
		}
		basicDER, err := asn1.Marshal(basic)
		if err != nil {
			t.Fatal(err)
		}
		resp := ocspResponse{Status: 0, ResponseBytes: ocspResponseBytes{
			ResponseType: oidOCSPBasic, Response: basicDER}}
		der, err := asn1.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	good := build(0, responder, responderKey)
	next, err := VerifyOCSPResponse(good, leaf, ca, time.Now())
	if err != nil {
		t.Fatalf("verify good OCSP: %v", err)
	}
	if !next.After(time.Now()) {
		t.Fatal("nextUpdate not in future")
	}
	revoked := build(1, responder, responderKey)
	if _, err := VerifyOCSPResponse(revoked, leaf, ca, time.Now()); err == nil {
		t.Fatal("revoked status must fail")
	}
	// Tampered byte breaks signature/parse.
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-5] ^= 0xff
	if _, err := VerifyOCSPResponse(tampered, leaf, ca, time.Now()); err == nil {
		t.Fatal("tampered OCSP must fail")
	}
	// Request builds.
	if _, err := BuildOCSPRequest(leaf, ca); err != nil {
		t.Fatal(err)
	}
}

func sha1Of(b []byte) []byte   { h := sha1.Sum(b); return h[:] }
func sha256Of(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// --- SPIFFE -----------------------------------------------------------------

func TestSPIFFEParseAndVerify(t *testing.T) {
	id, err := ParseSPIFFEID("spiffe://example.org/ns/prod/sa/billing")
	if err != nil || id.TrustDomain != "example.org" || id.Path != "/ns/prod/sa/billing" {
		t.Fatalf("parse = %+v err=%v", id, err)
	}
	for _, bad := range []string{
		"spiffe://EXAMPLE.org/x", "spiffe://example.org", "spiffe://example.org/",
		"https://example.org/x", "spiffe://example.org:443/x", "spiffe://example.org/a/../b",
		"spiffe://example.org/x?y=1",
	} {
		if _, err := ParseSPIFFEID(bad); err == nil {
			t.Fatalf("bad SPIFFE ID %q accepted", bad)
		}
	}
	ca, caKey := testCA(t, "spiffe-ca")
	uri, _ := url.Parse("spiffe://example.org/ns/prod/sa/billing")
	_, svid, _ := testLeaf(t, ca, caKey, &x509.Certificate{
		Subject: pkix.Name{CommonName: "billing"}, URIs: []*url.URL{uri},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	verifier := &SVIDVerifier{TrustDomains: []string{"example.org"}}
	if _, err := verifier.VerifyCertificate(svid); err != nil {
		t.Fatal(err)
	}
	other := &SVIDVerifier{TrustDomains: []string{"other.org"}}
	if _, err := other.VerifyCertificate(svid); err == nil {
		t.Fatal("non-allowlisted trust domain must fail")
	}
	empty := &SVIDVerifier{}
	if _, err := empty.VerifyCertificate(svid); err == nil {
		t.Fatal("empty allowlist must fail closed")
	}
}

func TestSPIFFEMTLSHandshake(t *testing.T) {
	ca, caKey := testCA(t, "spiffe-ca2")
	serverCert, _, _ := testLeaf(t, ca, caKey, &x509.Certificate{
		Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	verifier := &SVIDVerifier{TrustDomains: []string{"example.org"}}
	profile, err := NewSecurityProfile(WithCertificates(serverCert), WithSPIFFEMTLS(verifier, pool))
	if err != nil {
		t.Fatal(err)
	}
	serverCfg, err := profile.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if serverCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("mTLS must require+verify client cert")
	}
	mkClient := func(spiffe string) *tls.Config {
		uri, _ := url.Parse(spiffe)
		clientCert, _, _ := testLeaf(t, ca, caKey, &x509.Certificate{
			Subject: pkix.Name{CommonName: "workload"}, URIs: []*url.URL{uri},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		return &tls.Config{RootCAs: pool, ServerName: "example.com",
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCert}}
	}
	serverState, _, err := tlsHandshakePair(t, serverCfg, mkClient("spiffe://example.org/ns/prod/sa/billing"))
	if err != nil {
		t.Fatalf("good SVID handshake: %v", err)
	}
	if id, err := verifier.VerifyConnectionState(serverState); err != nil || id.Path != "/ns/prod/sa/billing" {
		t.Fatalf("identity = %+v err=%v", id, err)
	}
	if _, _, err := tlsHandshakePair(t, serverCfg, mkClient("spiffe://evil.org/ns/prod/sa/billing")); err == nil {
		t.Fatal("wrong trust domain SVID must be rejected")
	}
	noCert := &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS13}
	if _, _, err := tlsHandshakePair(t, serverCfg, noCert); err == nil {
		t.Fatal("missing client cert must be rejected")
	}
}

// --- 0-RTT policy -----------------------------------------------------------

func TestReplaySafeRoutePolicy(t *testing.T) {
	app := New()
	app.Get("/safe", func(c Ctx) error { return c.SendString("ok") }).ReplaySafe()
	app.Post("/pay", func(c Ctx) error { return c.SendString("ok") })
	app.Get("/plain", func(c Ctx) error { return c.SendString("ok") })

	if !app.earlyDataAllowed("GET", "x", "/safe", nil) {
		t.Fatal("marked route must allow early data")
	}
	if app.earlyDataAllowed("GET", "x", "/safe", [][2]string{{"authorization", "Bearer t"}}) {
		t.Fatal("early data with Authorization must be refused even on marked route")
	}
	if app.earlyDataAllowed("POST", "x", "/pay", nil) {
		t.Fatal("unmarked route must refuse early data")
	}
	if app.earlyDataAllowed("GET", "x", "/plain", nil) {
		t.Fatal("unmarked safe-method route must refuse early data (per-route, not per-method)")
	}
	if app.earlyDataAllowed("GET", "x", "/missing", nil) {
		t.Fatal("unknown route must refuse early data")
	}
	if h3EarlySafe("GET") {
		t.Fatal("buffered-path h3EarlySafe must fail closed")
	}
}

// --- RFC 9421 proof ---------------------------------------------------------

func proofTestMessage() ProofMessage {
	return ProofMessage{
		Method: "POST", Authority: "api.example.com", Path: "/v1/invoices/991/pay",
		Query: "dry_run=false", ContentType: "application/json",
		Authorization: "Bearer token-abc", Body: []byte(`{"amount":50000}`),
		ChannelBinding: []byte("channel-binding-value-0123456789"),
	}
}

func TestProofSignVerifyBothAlgs(t *testing.T) {
	for _, alg := range []string{ProofAlgEd25519, ProofAlgES256} {
		key, err := GenerateProofKey("key-1", alg)
		if err != nil {
			t.Fatal(err)
		}
		ring, err := NewProofKeyring(key)
		if err != nil {
			t.Fatal(err)
		}
		msg := proofTestMessage()
		headers, err := SignRequest(key, msg, SignOptions{})
		if err != nil {
			t.Fatal(err)
		}
		proof, err := VerifyRequest(msg, headers, ring.Resolve,
			VerifyOptions{Replay: NewReplayCache(1024)})
		if err != nil {
			t.Fatalf("%s verify: %v", alg, err)
		}
		if proof.KeyID != "key-1" || proof.Alg != alg {
			t.Fatalf("proof = %+v", proof)
		}
	}
}

func TestProofTamperAndStolenReplay(t *testing.T) {
	key, _ := GenerateProofKey("key-1", ProofAlgEd25519)
	ring, _ := NewProofKeyring(key)
	msg := proofTestMessage()
	headers, err := SignRequest(key, msg, SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	verify := func(m ProofMessage, h map[string]string) error {
		_, err := VerifyRequest(m, h, ring.Resolve, VerifyOptions{Replay: NewReplayCache(1024)})
		return err
	}
	// Stolen proof replayed on another channel.
	other := msg
	other.ChannelBinding = []byte("different-channel-binding-012345")
	if err := verify(other, headers); err == nil {
		t.Fatal("proof on other channel must fail")
	}
	// Tampered body / path / query / authority / method / auth / ct.
	for name, mutate := range map[string]func(*ProofMessage){
		"body":      func(m *ProofMessage) { m.Body = []byte(`{"amount":99999}`) },
		"path":      func(m *ProofMessage) { m.Path = "/v1/invoices/992/pay" },
		"query":     func(m *ProofMessage) { m.Query = "dry_run=true" },
		"authority": func(m *ProofMessage) { m.Authority = "evil.example.com" },
		"method":    func(m *ProofMessage) { m.Method = "GET" },
		"auth":      func(m *ProofMessage) { m.Authorization = "Bearer stolen" },
		"ct":        func(m *ProofMessage) { m.ContentType = "text/plain" },
	} {
		m := msg
		mutate(&m)
		if err := verify(m, headers); err == nil {
			t.Fatalf("tampered %s must fail", name)
		}
	}
	// Digest header tamper.
	h2 := map[string]string{}
	for k, v := range headers {
		h2[k] = v
	}
	h2["Content-Digest"] = ContentDigest([]byte("other"))
	if err := verify(msg, h2); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("digest tamper err = %v", err)
	}
	// Component-set tamper: dropping authorization from the set.
	h3 := map[string]string{}
	for k, v := range headers {
		h3[k] = v
	}
	h3["Signature-Input"] = strings.Replace(h3["Signature-Input"], ` "authorization"`, "", 1)
	if err := verify(msg, h3); err == nil {
		t.Fatal("reduced component set must fail")
	}
	// Alg confusion: message claims es256, key record is ed25519.
	h4 := map[string]string{}
	for k, v := range headers {
		h4[k] = v
	}
	h4["Signature-Input"] += `;alg="es256"`
	if err := verify(msg, h4); err == nil {
		t.Fatal("alg mismatch with key record must fail")
	}
	// Unknown key.
	otherKey, _ := GenerateProofKey("key-2", ProofAlgEd25519)
	h5, _ := SignRequest(otherKey, msg, SignOptions{})
	if err := verify(msg, h5); err == nil {
		t.Fatal("unknown keyid must fail")
	}
}

func TestProofExpiryAndNonceReplay(t *testing.T) {
	key, _ := GenerateProofKey("key-1", ProofAlgEd25519)
	ring, _ := NewProofKeyring(key)
	msg := proofTestMessage()
	cache := NewReplayCache(1024)
	headers, err := SignRequest(key, msg, SignOptions{Nonce: "nonce-12345678"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(msg, headers, ring.Resolve, VerifyOptions{Replay: cache}); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(msg, headers, ring.Resolve, VerifyOptions{Replay: cache}); !errors.Is(err, ErrProofReplay) {
		t.Fatalf("nonce replay err = %v", err)
	}
	// Expired proof.
	old, err := SignRequest(key, msg, SignOptions{
		Created: time.Now().Add(-10 * time.Minute), TTL: time.Minute, Nonce: "nonce-old-1234"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(msg, old, ring.Resolve, VerifyOptions{Replay: NewReplayCache(64)}); !errors.Is(err, ErrProofExpired) {
		t.Fatalf("expired err = %v", err)
	}
	// No replay cache = fail closed.
	if _, err := VerifyRequest(msg, headers, ring.Resolve, VerifyOptions{}); err == nil {
		t.Fatal("missing replay cache must fail closed")
	}
	// Cache full = reject, never evict live nonces.
	small := NewReplayCache(64) // 1 per shard
	filled := 0
	for i := 0; i < 10000 && filled < 64; i++ {
		if err := small.CheckAndRecord("scope", fmt.Sprintf("n-%d", i), time.Now().Add(time.Hour)); err == nil {
			filled++
		}
	}
	// Every shard now holds a live entry (or filled<64 if hash skew);
	// a fresh nonce hashing to a full shard must be rejected. Try many.
	rejected := false
	for i := 0; i < 10000; i++ {
		err := small.CheckAndRecord("scope", fmt.Sprintf("fresh-%d", i), time.Now().Add(time.Hour))
		if errors.Is(err, ErrReplayCacheFull) {
			rejected = true
			break
		}
	}
	if !rejected {
		t.Fatal("full replay cache must reject (fail closed)")
	}
}

func TestProofResponseAndWebhook(t *testing.T) {
	key, _ := GenerateProofKey("key-1", ProofAlgES256)
	ring, _ := NewProofKeyring(key)
	resp := ProofMessage{Status: 200, ContentType: "application/json",
		Body: []byte(`{"ok":true}`), ChannelBinding: []byte("channel-binding-value-0123456789")}
	headers, err := SignResponse(key, resp, SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyResponse(resp, headers, ring.Resolve, VerifyOptions{Replay: NewReplayCache(64)}); err != nil {
		t.Fatal(err)
	}
	resp.Status = 500
	if _, err := VerifyResponse(resp, headers, ring.Resolve, VerifyOptions{Replay: NewReplayCache(64)}); err == nil {
		t.Fatal("tampered status must fail")
	}

	body := []byte(`{"event":"invoice.paid"}`)
	wh, err := SignWebhook(key, "https://hooks.example.com/vayu?x=1", body, "application/json", SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWebhook("https://hooks.example.com/vayu?x=1", body, "application/json", wh, ring.Resolve,
		VerifyOptions{Replay: NewReplayCache(64)}); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWebhook("https://hooks.example.com/other?x=1", body, "application/json", wh, ring.Resolve,
		VerifyOptions{Replay: NewReplayCache(64)}); err == nil {
		t.Fatal("webhook URL tamper must fail")
	}
}

// --- JWT / JWKS -------------------------------------------------------------

func jwtClaims(overrides map[string]any) map[string]any {
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": "https://issuer.example.com", "aud": "api", "sub": "user-1",
		"iat": now, "exp": now + 300, "jti": "jwt-1",
	}
	for k, v := range overrides {
		claims[k] = v
	}
	return claims
}

func TestJWTVerifyAndJWKSRotation(t *testing.T) {
	key1, _ := GenerateProofKey("kid-1", ProofAlgEd25519)
	key2, _ := GenerateProofKey("kid-2", ProofAlgES256)
	jwksJSON, err := MarshalJWKS(key1, key2)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseJWKS(jwksJSON)
	if err != nil {
		t.Fatal(err)
	}
	opts := JWTVerifyOptions{Issuer: "https://issuer.example.com", Audience: "api"}
	token, err := SignJWT(key1, jwtClaims(nil))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyJWT(token, keys, opts)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" || claims.JTI != "jwt-1" {
		t.Fatalf("claims = %+v", claims)
	}
	// Wrong audience / issuer.
	if _, err := VerifyJWT(token, keys, JWTVerifyOptions{Issuer: opts.Issuer, Audience: "other"}); err == nil {
		t.Fatal("wrong aud must fail")
	}
	if _, err := VerifyJWT(token, keys, JWTVerifyOptions{Issuer: "https://evil.example.com", Audience: "api"}); err == nil {
		t.Fatal("wrong iss must fail")
	}
	// Rotation: kid-1 retired, kid-2 only. Old token fails, new works.
	rotated, _ := MarshalJWKS(key2)
	if err := keys.Rotate(rotated); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyJWT(token, keys, opts); err == nil {
		t.Fatal("retired kid must fail after rotation")
	}
	token2, err := SignJWT(key2, jwtClaims(map[string]any{"jti": "jwt-2"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyJWT(token2, keys, opts); err != nil {
		t.Fatalf("rotated key verify: %v", err)
	}
	// Expired.
	expired, _ := SignJWT(key2, jwtClaims(map[string]any{
		"iat": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(-time.Minute).Unix(), "jti": "jwt-3"}))
	if _, err := VerifyJWT(expired, keys, opts); err == nil {
		t.Fatal("expired JWT must fail")
	}
}

func TestJWTRejectsAlgConfusionAndMissingClaims(t *testing.T) {
	key, _ := GenerateProofKey("kid-1", ProofAlgEd25519)
	jwksJSON, _ := MarshalJWKS(key)
	keys, _ := ParseJWKS(jwksJSON)
	opts := JWTVerifyOptions{Issuer: "https://issuer.example.com", Audience: "api"}
	craft := func(header, claims map[string]any) string {
		h, _ := json.Marshal(header)
		p, _ := json.Marshal(claims)
		token, err := signJWS(key, h, p)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	// HS256 header with a valid EdDSA signature: alg from record wins.
	hs := craft(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "kid-1"}, jwtClaims(nil))
	if _, err := VerifyJWT(hs, keys, opts); err == nil {
		t.Fatal("HS256 must be rejected")
	}
	none := craft(map[string]any{"alg": "none", "typ": "JWT", "kid": "kid-1"}, jwtClaims(nil))
	if _, err := VerifyJWT(none, keys, opts); err == nil {
		t.Fatal("none alg must be rejected")
	}
	// Missing jti.
	claims := jwtClaims(nil)
	delete(claims, "jti")
	noJTI := craft(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": "kid-1"}, claims)
	if _, err := VerifyJWT(noJTI, keys, opts); err == nil {
		t.Fatal("missing jti must fail")
	}
	// Embedded jwk header (key injection) rejected.
	jwk, _ := JWKFromPublicKey("kid-1", key.Public)
	embedded := craft(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": "kid-1", "jwk": jwk}, jwtClaims(nil))
	if _, err := VerifyJWT(embedded, keys, opts); err == nil {
		t.Fatal("embedded jwk must be rejected")
	}
	// SignJWT refuses to mint without mandatory claims.
	if _, err := SignJWT(key, map[string]any{"iss": "x"}); err == nil {
		t.Fatal("SignJWT must require mandatory claims")
	}
	// JWKS with private material / duplicate kid rejected.
	if _, err := ParseJWKS([]byte(`{"keys":[{"kty":"OKP","kid":"a","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","d":"secret"}]}`)); err == nil {
		t.Fatal("JWKS with d must be rejected")
	}
}

// --- DPoP -------------------------------------------------------------------

func TestDPoPVerifyBindingsAndReplay(t *testing.T) {
	key, _ := GenerateProofKey("device-1", ProofAlgEd25519)
	thumb, err := JWKThumbprint(key.Public)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := NewDPoPNonceChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(challenge.WWWAuthenticate, "use_dpop_nonce") {
		t.Fatalf("challenge = %+v", challenge)
	}
	proof, err := SignDPoP(key, "POST", "https://api.example.com/v1/pay?x=1", "access-token-123", challenge.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	cache := NewReplayCache(1024)
	opts := DPoPOptions{
		Method: "POST", URL: "https://api.example.com/v1/pay",
		AccessToken: "access-token-123", ExpectedThumbprint: thumb,
		Nonce: challenge.Nonce, Replay: cache,
	}
	result, err := VerifyDPoP(proof, opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Thumbprint != thumb {
		t.Fatalf("thumbprint = %s", result.Thumbprint)
	}
	// jti replay.
	if _, err := VerifyDPoP(proof, opts); !errors.Is(err, ErrProofReplay) {
		t.Fatalf("DPoP replay err = %v", err)
	}
	// Wrong htu / htm / ath / cnf / nonce each fail with fresh proofs.
	fresh := func() string {
		p, err := SignDPoP(key, "POST", "https://api.example.com/v1/pay", "access-token-123", challenge.Nonce)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	bad := opts
	bad.URL = "https://api.example.com/v1/other"
	if _, err := VerifyDPoP(fresh(), bad); err == nil {
		t.Fatal("htu mismatch must fail")
	}
	bad = opts
	bad.Method = "GET"
	if _, err := VerifyDPoP(fresh(), bad); err == nil {
		t.Fatal("htm mismatch must fail")
	}
	bad = opts
	bad.AccessToken = "different-token"
	if _, err := VerifyDPoP(fresh(), bad); err == nil {
		t.Fatal("ath mismatch must fail")
	}
	bad = opts
	bad.ExpectedThumbprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := VerifyDPoP(fresh(), bad); err == nil {
		t.Fatal("cnf.jkt mismatch must fail")
	}
	bad = opts
	bad.Nonce = "wrong-nonce"
	if _, err := VerifyDPoP(fresh(), bad); err == nil {
		t.Fatal("nonce mismatch must fail")
	}
	// ES256 DPoP also works.
	ecKey, _ := GenerateProofKey("device-2", ProofAlgES256)
	ecProof, err := SignDPoP(ecKey, "GET", "https://api.example.com/v1/me", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDPoP(ecProof, DPoPOptions{
		Method: "GET", URL: "https://api.example.com/v1/me", Replay: NewReplayCache(64)}); err != nil {
		t.Fatal(err)
	}
	// A plain JWT is not a DPoP proof.
	jwt, _ := SignJWT(key, jwtClaims(nil))
	if _, err := VerifyDPoP(jwt, opts); err == nil {
		t.Fatal("non-dpop typ must fail")
	}
	_ = ed25519.PublicKeySize
	_ = net.IPv4len
}
