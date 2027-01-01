package vayu

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	mathrand "math/rand"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type testSink struct {
	mu     sync.Mutex
	events []SecurityEvent
}

func (s *testSink) AppendSecurityEvent(ev SecurityEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return nil
}

func (s *testSink) count(kind string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

var capTestKey = []byte("0123456789abcdef0123456789abcdef")

func hmacIssuer(t *testing.T, opts ...CapIssuerOption) *CapIssuer {
	t.Helper()
	iss, err := NewHMACCapIssuer(capTestKey, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return iss
}

func edIssuer(t *testing.T, opts ...CapIssuerOption) (*CapIssuer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := NewEd25519CapIssuer(priv, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return iss, pub
}

func baseClaims(now time.Time) CapClaims {
	return CapClaims{
		Audience: "billing", Tenant: "42", Resource: "invoice/*",
		Action: "invoice:*", ExpiresAt: now.Add(10 * time.Minute),
		MaxUses: 5, MaxBytes: 10000, MaxAmount: 50000, RatePerMin: 100,
		Purpose: "billing", Subject: "user-1",
	}
}

func TestCapMintVerifyHMAC(t *testing.T) {
	now := time.Now()
	sink := &testSink{}
	iss := hmacIssuer(t, IssuerSink(sink))
	cap, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cap.Token(), "vc1m.") {
		t.Fatalf("token prefix: %s", cap.Token())
	}
	if sink.count("cap.mint") != 1 {
		t.Fatalf("mint events=%d", sink.count("cap.mint"))
	}
	got, err := iss.Verify(cap.Token())
	if err != nil {
		t.Fatal(err)
	}
	cl := got.Claims()
	if cl.Tenant != "42" || cl.Action != "invoice:*" || cl.Resource != "invoice/*" ||
		cl.MaxUses != 5 || cl.MaxAmount != 50000 || cl.Subject != "user-1" || cl.ID == "" {
		t.Fatalf("claims roundtrip: %+v", cl)
	}
	if err := got.Check("invoice:read", "invoice/42", "42", 100, 10); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		action, resource, tenant string
		amount, bytes            int64
	}{
		{"billing:charge", "invoice/42", "42", 0, 0},
		{"invoice:read", "order/42", "42", 0, 0},
		{"invoice:read", "invoice/42", "99", 0, 0},
		{"invoice:read", "invoice/42", "", 0, 0},
		{"invoice:read", "invoice/42", "42", 50001, 0},
		{"invoice:read", "invoice/42", "42", 0, 10001},
	} {
		if err := got.Check(tc.action, tc.resource, tc.tenant, tc.amount, tc.bytes); err == nil {
			t.Fatalf("Check(%+v) unexpectedly passed", tc)
		}
	}
	// Tamper + wrong key.
	tok := []byte(cap.Token())
	tok[len(tok)-2] ^= 1
	if _, err := iss.Verify(string(tok)); err == nil {
		t.Fatal("tampered token verified")
	}
	other, _ := NewHMACCapIssuer([]byte("abcdef0123456789abcdef0123456789"))
	if _, err := other.Verify(cap.Token()); !errors.Is(err, ErrCapSignature) {
		t.Fatalf("wrong key err=%v", err)
	}
	if _, err := NewHMACCapIssuer([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
	var zero Cap
	if err := zero.Check("a", "b", "c", 0, 0); !errors.Is(err, ErrCapInvalid) {
		t.Fatalf("zero cap check err=%v", err)
	}
}

func TestCapMintVerifyEd25519(t *testing.T) {
	now := time.Now()
	iss, pub := edIssuer(t)
	cap, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(cap.token, ".") != 2 {
		t.Fatalf("in-process ed token should carry seed segment: %s", cap.token)
	}
	presented := cap.Token()
	if strings.Count(presented, ".") != 1 {
		t.Fatalf("presentation token must strip seed: %s", presented)
	}
	verifier, err := NewEd25519CapVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(presented)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Mint(baseClaims(now)); !errors.Is(err, ErrCapVerifyOnly) {
		t.Fatalf("verifier mint err=%v", err)
	}
	// Presented token cannot attenuate; in-process cap can, offline.
	if _, err := got.Attenuate(CaveatResource("invoice/42")); !errors.Is(err, ErrCapNoDelegation) {
		t.Fatalf("attenuate presented err=%v", err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatAction("invoice:read"),
		CaveatMaxUses(1), CaveatExpiresIn(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	grandchild, err := child.Attenuate(CaveatMaxAmount(100))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.Verify(grandchild.Token())
	if err != nil {
		t.Fatal(err)
	}
	cl := verified.Claims()
	if cl.Resource != "invoice/42" || cl.Action != "invoice:read" || cl.MaxUses != 1 || cl.MaxAmount != 100 {
		t.Fatalf("attenuated claims: %+v", cl)
	}
	// HMAC token presented to Ed issuer (and vice versa) rejected.
	hmacIss := hmacIssuer(t)
	hcap, _ := hmacIss.Mint(baseClaims(now))
	if _, err := verifier.Verify(hcap.Token()); err == nil {
		t.Fatal("hmac token verified by ed issuer")
	}
	if _, err := hmacIss.Verify(presented); err == nil {
		t.Fatal("ed token verified by hmac issuer")
	}
}

func TestCapAttenuateNarrowingAndWidening(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	parent, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	valid := []Caveat{
		CaveatAction("invoice:read"), CaveatResource("invoice/42"),
		CaveatResource("invoice/42/*"), CaveatTenant("42"),
		CaveatAudience("billing"), CaveatSubject("user-1"),
		CaveatPurpose("billing"), CaveatExpiresIn(time.Minute),
		CaveatNotBefore(now.Add(time.Minute)), CaveatMaxUses(1),
		CaveatMaxBytes(10), CaveatMaxAmount(10), CaveatRatePerMin(1),
		CaveatSourcePin("203.0.113.7"), CaveatPoPThumb("thumb"),
	}
	for _, cav := range valid {
		child, err := parent.Attenuate(cav)
		if err != nil {
			t.Fatalf("valid caveat %s: %v", cav.kind.name(), err)
		}
		if _, err := iss.Verify(child.Token()); err != nil && !errors.Is(err, ErrCapNotYetValid) {
			t.Fatalf("verify attenuated %s: %v", cav.kind.name(), err)
		}
	}
	widening := []Caveat{
		CaveatAction("*"), CaveatAction("billing:*"), CaveatAction("invoice:*"),
		CaveatResource("*"), CaveatResource("order/*"), CaveatResource("invoice/*"),
		CaveatTenant("99"), CaveatAudience("other"), CaveatSubject("user-2"),
		CaveatPurpose("other"), CaveatExpiresAt(now.Add(time.Hour)),
		CaveatMaxUses(6), CaveatMaxUses(0), CaveatMaxBytes(10001),
		CaveatMaxBytes(0), CaveatMaxAmount(50001), CaveatRatePerMin(101),
		CaveatRatePerMin(0),
	}
	// Note: CaveatAction("invoice:*") equals parent action: allowed.
	// CaveatResource("invoice/*") equals parent: allowed. Remove those
	// two from widening expectations by checking separately.
	for _, cav := range widening {
		_, err := parent.Attenuate(cav)
		if cav.s == "invoice:*" || cav.s == "invoice/*" {
			if err != nil {
				t.Fatalf("equal caveat %s rejected: %v", cav.s, err)
			}
			continue
		}
		if !errors.Is(err, ErrCapWidening) {
			t.Fatalf("widening caveat %s=%q err=%v", cav.kind.name(), cav.s, err)
		}
	}
	// nbf earlier than parent nbf.
	nbfParent, _ := iss.Mint(func() CapClaims {
		c := baseClaims(now)
		c.NotBefore = now.Add(2 * time.Minute)
		return c
	}())
	if _, err := nbfParent.Attenuate(CaveatNotBefore(now.Add(time.Minute))); !errors.Is(err, ErrCapWidening) {
		t.Fatalf("nbf widening err=%v", err)
	}
	// Hand-crafted widening block with a valid HMAC chain: Verify folds
	// and rejects.
	parsed, err := parseCapToken(parent.Token(), iss.maxTokenBytes, iss.maxCaveats)
	if err != nil {
		t.Fatal(err)
	}
	block := encodeBlock([]Caveat{CaveatTenant("99")}, nil)
	sig := hmacSign(parsed.blocks[len(parsed.blocks)-1].sig, attenuateSignInput(block))
	blocks := [][]byte{parsed.blocks[0].raw, block}
	sigs := [][]byte{parsed.blocks[0].sig, sig}
	forged := capPrefixHMAC + capB64(payloadForTest(parsed.keyID, blocks, sigs))
	if _, err := iss.Verify(forged); !errors.Is(err, ErrCapWidening) {
		t.Fatalf("hand-crafted widening err=%v", err)
	}
	// Unknown caveat kind, validly chained: bounded parser rejects.
	block = encodeBlock([]Caveat{{kind: caveatKind(200), s: "x"}}, nil)
	sig = hmacSign(parsed.blocks[len(parsed.blocks)-1].sig, attenuateSignInput(block))
	forged = capPrefixHMAC + capB64(payloadForTest(parsed.keyID, [][]byte{parsed.blocks[0].raw, block}, [][]byte{parsed.blocks[0].sig, sig}))
	if _, err := iss.Verify(forged); err == nil {
		t.Fatal("unknown caveat kind verified")
	}
}

func payloadForTest(keyID string, blocks, sigs [][]byte) []byte {
	return encodePayload(keyID, blocks, sigs)
}

func capB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestCapExpiryEpochDenylist(t *testing.T) {
	now := time.Now()
	clock := now
	iss := hmacIssuer(t, IssuerClock(func() time.Time { return clock }))
	cap, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	clock = now.Add(11 * time.Minute)
	if _, err := iss.Verify(cap.Token()); !errors.Is(err, ErrCapExpired) {
		t.Fatalf("expired err=%v", err)
	}
	clock = now
	nbf := baseClaims(now)
	nbf.NotBefore = now.Add(5 * time.Minute)
	nbfCap, err := iss.Mint(nbf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(nbfCap.Token()); !errors.Is(err, ErrCapNotYetValid) {
		t.Fatalf("nbf err=%v", err)
	}
	// Epoch: tenant bump kills tenant caps only; global kills all.
	other := baseClaims(now)
	other.Tenant = "77"
	otherCap, _ := iss.Mint(other)
	iss.BumpEpoch("42")
	if _, err := iss.Verify(cap.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("epoch tenant err=%v", err)
	}
	if _, err := iss.Verify(otherCap.Token()); err != nil {
		t.Fatalf("other tenant after bump: %v", err)
	}
	iss.BumpEpoch("")
	if _, err := iss.Verify(otherCap.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("epoch global err=%v", err)
	}
	// New mints stamp the new epoch and verify.
	fresh, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(fresh.Token()); err != nil {
		t.Fatal(err)
	}
	// Denylist.
	if err := iss.RevokeCap(fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(fresh.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("denylist err=%v", err)
	}
	// Bounded denylist fails closed.
	small := hmacIssuer(t, IssuerRegistryCaps(1, 10))
	if err := small.Revoke("a", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := small.Revoke("b", now.Add(time.Hour)); !errors.Is(err, ErrCapDenylistFull) {
		t.Fatalf("denylist full err=%v", err)
	}
	// Mint guards: TTL ceiling, stale epoch.
	long := baseClaims(now)
	long.ExpiresAt = now.Add(48 * time.Hour)
	if _, err := iss.Mint(long); err == nil {
		t.Fatal("over-long TTL minted")
	}
	stale := baseClaims(now)
	stale.Epoch = 999
	if _, err := iss.Mint(stale); err == nil {
		t.Fatal("future epoch minted")
	}
}

func TestCapMaxUsesAndRate(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	claims := baseClaims(now)
	claims.MaxUses = 1
	claims.RatePerMin = 0
	cap, err := iss.Mint(claims)
	if err != nil {
		t.Fatal(err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"))
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Consume("invoice:read", "invoice/42", "42", 0, 0); err != nil {
		t.Fatal(err)
	}
	// Shared lineage budget: parent is now exhausted too.
	if err := cap.Consume("invoice:read", "invoice/42", "42", 0, 0); !errors.Is(err, ErrCapExhausted) {
		t.Fatalf("lineage exhausted err=%v", err)
	}
	// Wire path: registry keyed by ID, shared across attenuations.
	wire, err := iss.Mint(claims)
	if err != nil {
		t.Fatal(err)
	}
	wireChild, _ := wire.Attenuate(CaveatResource("invoice/42"))
	v1, err := iss.Verify(wire.Token())
	if err != nil {
		t.Fatal(err)
	}
	v2, err := iss.Verify(wireChild.Token())
	if err != nil {
		t.Fatal(err)
	}
	if err := v1.Consume("invoice:read", "invoice/42", "42", 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := v2.Consume("invoice:read", "invoice/42", "42", 0, 0); !errors.Is(err, ErrCapExhausted) {
		t.Fatalf("wire registry exhausted err=%v", err)
	}
	// Rate: denial refunds the use.
	rateClaims := baseClaims(now)
	rateClaims.MaxUses = 10
	rateClaims.RatePerMin = 1
	rcap, err := iss.Mint(rateClaims)
	if err != nil {
		t.Fatal(err)
	}
	if err := rcap.Consume("invoice:read", "invoice/42", "42", 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := rcap.Consume("invoice:read", "invoice/42", "42", 0, 0); !errors.Is(err, ErrCapRate) {
		t.Fatalf("rate err=%v", err)
	}
	if got := rcap.usesPeek(); got != 1 {
		t.Fatalf("rate denial spent a use: uses=%d", got)
	}
}

func TestCapCanary(t *testing.T) {
	sink := &testSink{}
	iss := hmacIssuer(t, IssuerSink(sink))
	canary, err := iss.MintCanary(CapClaims{Tenant: "42", Subject: "decoy"})
	if err != nil {
		t.Fatal(err)
	}
	if !canary.IsCanary() {
		t.Fatal("MintCanary not flagged")
	}
	if _, err := iss.Verify(canary.Token()); !errors.Is(err, ErrCapCanary) {
		t.Fatalf("canary verify err=%v", err)
	}
	if sink.count("canary.present") != 1 {
		t.Fatalf("canary events=%d", sink.count("canary.present"))
	}
	if err := canary.Check("canary:present", "canary/x", "42", 0, 0); !errors.Is(err, ErrCapCanary) {
		t.Fatalf("canary check err=%v", err)
	}
	if sink.count("canary.present") != 2 {
		t.Fatalf("canary events=%d", sink.count("canary.present"))
	}
	// Attenuated canary stays a canary.
	child, err := canary.Attenuate(CaveatResource("canary/42"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(child.Token()); !errors.Is(err, ErrCapCanary) {
		t.Fatalf("attenuated canary err=%v", err)
	}
	// Forged canary (bad signature) must not raise the alarm.
	tok := []byte(canary.Token())
	tok[len(tok)-2] ^= 1
	before := sink.count("canary.present")
	if _, err := iss.Verify(string(tok)); err == nil || errors.Is(err, ErrCapCanary) {
		t.Fatalf("forged canary err=%v", err)
	}
	if sink.count("canary.present") != before {
		t.Fatal("forged canary fired alarm")
	}
}

func TestCapKeyRotation(t *testing.T) {
	now := time.Now()
	old := hmacIssuer(t, IssuerKeyID("k1"))
	oldCap, err := old.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewHMACCapIssuer([]byte("abcdef0123456789abcdef0123456789"),
		IssuerKeyID("k2"), IssuerPreviousHMACKey("k1", capTestKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotated.Verify(oldCap.Token()); err != nil {
		t.Fatalf("previous key verify: %v", err)
	}
	newCap, err := rotated.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Verify(newCap.Token()); err == nil {
		t.Fatal("old issuer verified new-key token")
	}
}

func TestCapBoundedParse(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t, IssuerLimits(8192, 14))
	cap, err := iss.Mint(baseClaims(now)) // 13 root caveats
	if err != nil {
		t.Fatal(err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.Attenuate(CaveatMaxUses(1)); err == nil {
		t.Fatal("attenuate beyond caveat cap accepted")
	}
	if _, err := iss.Verify(strings.Repeat("A", 20000)); err == nil {
		t.Fatal("oversized token accepted")
	}
	for _, garbage := range []string{"", "vc1m.", "vc1m.!!!", "vc9m.aaaa", "Bearer x", "vc1e.aaaa.bbbb"} {
		if _, err := iss.Verify(garbage); err == nil {
			t.Fatalf("garbage %q verified", garbage)
		}
	}
}

// Property: random attenuation sequences never widen any dimension.
func TestCapAttenuationNeverWidensProperty(t *testing.T) {
	rng := mathrand.New(mathrand.NewSource(20261231))
	now := time.Now()
	iss := hmacIssuer(t)
	actions := []string{"invoice:*", "invoice:read", "invoice:pay", "billing:*", "billing:charge", "*"}
	resources := []string{"invoice/*", "invoice/42", "invoice/99", "order/*", "*"}
	tenants := []string{"42", "99", ""}
	subjects := []string{"user-1", "user-2", ""}
	for iter := 0; iter < 200; iter++ {
		claims := CapClaims{
			Audience: "billing", Tenant: tenants[rng.Intn(2)],
			Resource: resources[rng.Intn(3)], Action: actions[rng.Intn(3)],
			ExpiresAt: now.Add(time.Duration(5+rng.Intn(55)) * time.Minute),
			MaxUses:   rng.Intn(6), MaxBytes: int64(rng.Intn(10000)),
			MaxAmount: int64(rng.Intn(50000)), RatePerMin: rng.Intn(100),
			Purpose: "billing", Subject: subjects[rng.Intn(2)],
		}
		cap, err := iss.Mint(claims)
		if err != nil {
			t.Fatalf("iter %d mint: %v", iter, err)
		}
		for step := 0; step < 12; step++ {
			cav := randomCaveat(rng, now, actions, resources, tenants, subjects)
			prev := cap.Claims()
			child, err := cap.Attenuate(cav)
			if err != nil {
				continue // rejected narrowing/widening attempt: fine
			}
			assertNeverWidens(t, prev, child.Claims())
			verified, err := iss.Verify(child.Token())
			if err != nil {
				if !errors.Is(err, ErrCapNotYetValid) && !errors.Is(err, ErrCapExpired) {
					t.Fatalf("iter %d step %d verify attenuated: %v", iter, step, err)
				}
				// Time-window rejection is fine; fold directly to
				// still check the narrowing property on the wire form.
				parsed, perr := parseCapToken(child.Token(), iss.maxTokenBytes, iss.maxCaveats)
				if perr != nil {
					t.Fatal(perr)
				}
				folded, _, ferr := foldBlocks(&parsed, now)
				if ferr != nil {
					t.Fatal(ferr)
				}
				assertNeverWidens(t, prev, folded)
			} else {
				assertNeverWidens(t, prev, verified.Claims())
			}
			cap = child
		}
	}
}

func randomCaveat(rng *mathrand.Rand, now time.Time, actions, resources, tenants, subjects []string) Caveat {
	switch rng.Intn(12) {
	case 0:
		return CaveatAction(actions[rng.Intn(len(actions))])
	case 1:
		return CaveatResource(resources[rng.Intn(len(resources))])
	case 2:
		return CaveatTenant(tenants[rng.Intn(len(tenants))])
	case 3:
		return CaveatSubject(subjects[rng.Intn(len(subjects))])
	case 4:
		return CaveatExpiresAt(now.Add(time.Duration(rng.Intn(90)) * time.Minute))
	case 5:
		return CaveatNotBefore(now.Add(time.Duration(rng.Intn(30)) * time.Minute))
	case 6:
		return CaveatMaxUses(rng.Intn(8))
	case 7:
		return CaveatMaxBytes(int64(rng.Intn(12000)))
	case 8:
		return CaveatMaxAmount(int64(rng.Intn(60000)))
	case 9:
		return CaveatRatePerMin(rng.Intn(120))
	case 10:
		return CaveatAudience([]string{"billing", "other", ""}[rng.Intn(3)])
	default:
		return CaveatPurpose([]string{"billing", "other", ""}[rng.Intn(3)])
	}
}

func assertNeverWidens(t *testing.T, prev, next CapClaims) {
	t.Helper()
	if next.Action != prev.Action && !actionSubset(next.Action, prev.Action) {
		t.Fatalf("action widened %q -> %q", prev.Action, next.Action)
	}
	if next.Resource != prev.Resource && !resourceSubset(next.Resource, prev.Resource) {
		t.Fatalf("resource widened %q -> %q", prev.Resource, next.Resource)
	}
	for _, dim := range []struct{ name, p, n string }{
		{"tenant", prev.Tenant, next.Tenant}, {"aud", prev.Audience, next.Audience},
		{"subject", prev.Subject, next.Subject}, {"purpose", prev.Purpose, next.Purpose},
		{"src", prev.SourcePin, next.SourcePin}, {"pop", prev.PoPThumb, next.PoPThumb},
	} {
		if dim.p != "" && dim.n != dim.p {
			t.Fatalf("%s widened %q -> %q", dim.name, dim.p, dim.n)
		}
	}
	if next.ExpiresAt.After(prev.ExpiresAt) {
		t.Fatalf("exp widened %s -> %s", prev.ExpiresAt, next.ExpiresAt)
	}
	if !prev.NotBefore.IsZero() && next.NotBefore.Before(prev.NotBefore) {
		t.Fatalf("nbf widened %s -> %s", prev.NotBefore, next.NotBefore)
	}
	limit := func(name string, p, n int64) {
		if p > 0 && (n == 0 || n > p) {
			t.Fatalf("%s widened %d -> %d", name, p, n)
		}
	}
	limit("max_uses", int64(prev.MaxUses), int64(next.MaxUses))
	limit("max_bytes", prev.MaxBytes, next.MaxBytes)
	limit("max_amount", prev.MaxAmount, next.MaxAmount)
	limit("rate", int64(prev.RatePerMin), int64(next.RatePerMin))
	if next.ID != prev.ID || next.Epoch != prev.Epoch {
		t.Fatalf("id/epoch changed %q/%d -> %q/%d", prev.ID, prev.Epoch, next.ID, next.Epoch)
	}
}

func FuzzCapParse(f *testing.F) {
	now := time.Now()
	hmacIss, _ := NewHMACCapIssuer(capTestKey)
	hcap, _ := hmacIss.Mint(baseClaims(now))
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	edIss, _ := NewEd25519CapIssuer(priv)
	ecap, _ := edIss.Mint(baseClaims(now))
	for _, seed := range []string{
		hcap.Token(), ecap.Token(), ecap.token, "", "vc1m.", "vc1e.aaaa",
		"vc1m.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		strings.Repeat("vc1m.A", 500),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		// Must never panic; errors are fine.
		_, _ = hmacIss.Verify(token)
		_, _ = edIss.Verify(token)
		_, _ = parseCapToken(token, defaultCapMaxTokenBytes, defaultCapMaxCaveats)
	})
}

// ---- middleware tests with a fake Ctx ----

type fakeCtx struct {
	Ctx
	ext         map[string]any
	headers     map[string]string
	respHeaders map[string]string
	params      map[string]string
	path        string
	routeName   string
	remoteIP    string
	body        []byte
}

func newFakeCtx() *fakeCtx {
	return &fakeCtx{
		ext: map[string]any{}, headers: map[string]string{},
		respHeaders: map[string]string{}, params: map[string]string{},
		path: "/invoices/42", remoteIP: "203.0.113.7",
	}
}
func (f *fakeCtx) Ext(k string) any       { return f.ext[k] }
func (f *fakeCtx) SetExt(k string, v any) { f.ext[k] = v }
func (f *fakeCtx) Get(k string) string    { return f.headers[k] }
func (f *fakeCtx) Set(k, v string) Ctx    { f.respHeaders[k] = v; return f }
func (f *fakeCtx) Params(k string) string { return f.params[k] }
func (f *fakeCtx) Path() string           { return f.path }
func (f *fakeCtx) RouteName() string      { return f.routeName }
func (f *fakeCtx) RemoteIP() string       { return f.remoteIP }
func (f *fakeCtx) Body() []byte           { return f.body }

func runMW(mw Middleware, c Ctx) (bool, error) {
	called := false
	err := mw(func(c Ctx) error { called = true; return nil })(c)
	return called, err
}

func statusOf(err error) int {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

func TestRequireMiddleware(t *testing.T) {
	now := time.Now()
	sink := &testSink{}
	cfg := NewCapConfig(WithCapHMACKey(capTestKey), WithCapSink(sink))
	iss, err := cfg.ResolveIssuer()
	if err != nil {
		t.Fatal(err)
	}
	spec := CapSpec{Action: "invoice:read", Resource: "invoice/:id", Tenant: "42", MaxUses: 5, TTL: 15 * time.Minute}
	mw := cfg.RequireNamed("GET /invoices/:id", spec)

	// Missing / malformed -> 401.
	c := newFakeCtx()
	c.params["id"] = "42"
	if called, err := runMW(mw, c); called || statusOf(err) != 401 {
		t.Fatalf("missing: called=%v err=%v", called, err)
	}
	c.headers["Authorization"] = "Bearer abc"
	if called, err := runMW(mw, c); called || statusOf(err) != 401 {
		t.Fatalf("wrong scheme: called=%v err=%v", called, err)
	}
	// Valid cap -> next, ext stored.
	cap, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	c.headers["Authorization"] = "Cap " + cap.Token()
	called, err := runMW(mw, c)
	if !called || err != nil {
		t.Fatalf("valid: called=%v err=%v", called, err)
	}
	if got, ok := CapFromCtx(c); !ok || got.Claims().Tenant != "42" {
		t.Fatalf("CapFromCtx: %+v %v", got.Claims(), ok)
	}
	if _, ok := ClaimsFromCtx(c); !ok {
		t.Fatal("ClaimsFromCtx missing")
	}
	// Resource param mismatch: cap bound to invoice/42, route id=99.
	bound, _ := cap.Attenuate(CaveatResource("invoice/42"))
	c2 := newFakeCtx()
	c2.params["id"] = "99"
	c2.headers["Authorization"] = "Cap " + bound.Token()
	if called, err := runMW(mw, c2); called || statusOf(err) != 403 {
		t.Fatalf("resource mismatch: called=%v err=%v", called, err)
	}
	// Unbound tenant cap does not satisfy tenant-bound route.
	unboundClaims := baseClaims(now)
	unboundClaims.Tenant = ""
	unbound, _ := iss.Mint(unboundClaims)
	c3 := newFakeCtx()
	c3.params["id"] = "42"
	c3.headers["Authorization"] = "Cap " + unbound.Token()
	if called, err := runMW(mw, c3); called || statusOf(err) != 403 {
		t.Fatalf("unbound tenant: called=%v err=%v", called, err)
	}
	// Ceilings: unlimited uses vs spec MaxUses, long TTL vs spec TTL.
	ceilSpec := CapSpec{Action: "invoice:read", Resource: "invoice/*", MaxUses: 1, TTL: time.Minute}
	ceilMW := cfg.RequireNamed("ceil", ceilSpec)
	c4 := newFakeCtx()
	c4.headers["Authorization"] = "Cap " + cap.Token() // MaxUses 5, 10m TTL
	if called, err := runMW(ceilMW, c4); called || statusOf(err) != 403 {
		t.Fatalf("ceiling: called=%v err=%v", called, err)
	}
	// PoP required.
	popMW := cfg.RequireNamed("pop", CapSpec{Action: "invoice:read", Resource: "invoice/*", RequirePoP: true})
	c5 := newFakeCtx()
	c5.headers["Authorization"] = "Cap " + cap.Token()
	if called, err := runMW(popMW, c5); called || statusOf(err) != 403 {
		t.Fatalf("pop: called=%v err=%v", called, err)
	}
	// Skip.
	skipMW := cfg.RequireNamed("skip", spec, RequireSkip(func(c Ctx) bool { return true }))
	if called, err := runMW(skipMW, newFakeCtx()); !called || err != nil {
		t.Fatalf("skip: called=%v err=%v", called, err)
	}
	// Custom header, raw scheme.
	rawMW := cfg.RequireNamed("raw", spec, RequireHeader("X-Cap"), RequireScheme("-"))
	c6 := newFakeCtx()
	c6.params["id"] = "42"
	c6.headers["X-Cap"] = cap.Token()
	if called, err := runMW(rawMW, c6); !called || err != nil {
		t.Fatalf("raw header: called=%v err=%v", called, err)
	}
	// No issuer anywhere -> fail closed 500.
	SetDefaultCapConfig(nil)
	noIssMW := Require(CapSpec{Action: "invoice:read"})
	if called, err := runMW(noIssMW, newFakeCtx()); called || statusOf(err) != 500 {
		t.Fatalf("no issuer: called=%v err=%v", called, err)
	}
	if sink.count("cap.deny") == 0 {
		t.Fatal("no cap.deny events recorded")
	}
	// max_uses=1 wire token through Require: second presentation 403.
	oneClaims := baseClaims(now)
	oneClaims.MaxUses = 1
	one, _ := iss.Mint(oneClaims)
	oneMW := cfg.RequireNamed("one", CapSpec{Action: "invoice:read", Resource: "invoice/*", MaxUses: 1})
	for i, want := range []int{0, 403} {
		cc := newFakeCtx()
		cc.headers["Authorization"] = "Cap " + one.Token()
		called, err := runMW(oneMW, cc)
		if want == 0 && (!called || err != nil) {
			t.Fatalf("first use: called=%v err=%v", called, err)
		}
		if want == 403 && (called || statusOf(err) != 403) {
			t.Fatalf("second use (%d): called=%v err=%v", i, called, err)
		}
	}
	// Canary through Require: 403 + alarm.
	canary, _ := iss.MintCanary()
	cc := newFakeCtx()
	cc.headers["Authorization"] = "Cap " + canary.Token()
	if called, err := runMW(mw, cc); called || statusOf(err) != 403 {
		t.Fatalf("canary require: called=%v err=%v", called, err)
	}
	if sink.count("canary.present") != 1 {
		t.Fatalf("canary events=%d", sink.count("canary.present"))
	}
}

func TestExchangeIdentity(t *testing.T) {
	now := time.Now()
	cfg := NewCapConfig(WithCapHMACKey(capTestKey))
	iss, _ := cfg.ResolveIssuer()
	spec := CapSpec{Action: "invoice:read", Resource: "invoice/*", Tenant: "42", MaxUses: 1, TTL: 5 * time.Minute}
	exchange := cfg.ExchangeIdentity(func(c Ctx) (CapClaims, error) {
		if c.Get("X-User") == "" {
			return CapClaims{}, errors.New("no identity")
		}
		return CapClaimsFromSpec(spec, c.Get("X-User"), "42", now), nil
	}, ExchangeHeader("X-Vayu-Cap"), ExchangeManifest("exchange invoice:read", spec))

	c := newFakeCtx()
	if called, err := runMW(exchange, c); called || statusOf(err) != 401 {
		t.Fatalf("exchange no identity: called=%v err=%v", called, err)
	}
	c.headers["X-User"] = "user-9"
	called, err := runMW(exchange, c)
	if !called || err != nil {
		t.Fatalf("exchange: called=%v err=%v", called, err)
	}
	token := c.respHeaders["X-Vayu-Cap"]
	if token == "" {
		t.Fatal("exchange header missing")
	}
	if got, ok := CapFromCtx(c); !ok || got.Claims().Subject != "user-9" {
		t.Fatalf("exchange ext: %+v", got.Claims())
	}
	// The exchanged token satisfies Require exactly once.
	mw := cfg.RequireNamed("GET /invoices/:id", CapSpec{Action: "invoice:read", Resource: "invoice/:id", Tenant: "42", MaxUses: 1})
	c2 := newFakeCtx()
	c2.params["id"] = "7"
	c2.headers["Authorization"] = "Cap " + token
	if called, err := runMW(mw, c2); !called || err != nil {
		t.Fatalf("require exchanged: called=%v err=%v", called, err)
	}
	_ = iss
	// Manifest recorded both entries.
	names := map[string]bool{}
	for _, e := range cfg.Manifest() {
		names[e.Name] = true
	}
	if !names["exchange invoice:read"] || !names["GET /invoices/:id"] {
		t.Fatalf("manifest names: %v", names)
	}
}

func TestManifestDiffAndBCL(t *testing.T) {
	old := []ManifestEntry{
		{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "invoice/*", Tenant: "42", MaxUses: 1, TTL: "5m", RequirePoP: true},
		{Name: "POST /pay", Action: "invoice:pay", Resource: "invoice/*", MaxAmount: 50000, TTL: "1m"},
	}
	narrower := []ManifestEntry{
		{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "invoice/42", Tenant: "42", MaxUses: 1, TTL: "1m", RequirePoP: true},
	}
	if w, err := DiffManifest(old, narrower); err != nil || len(w) != 0 {
		t.Fatalf("narrowing diff: %v %v", w, err)
	}
	if err := CheckManifest(old, narrower); err != nil {
		t.Fatal(err)
	}
	widenings := []struct {
		name string
		new  []ManifestEntry
	}{
		{"new route", append(append([]ManifestEntry{}, old...), ManifestEntry{Name: "DELETE /x", Action: "invoice:delete"})},
		{"action", []ManifestEntry{{Name: "GET /invoices/:id", Action: "invoice:*", Resource: "invoice/*", Tenant: "42", MaxUses: 1, TTL: "5m", RequirePoP: true}}},
		{"resource", []ManifestEntry{{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "*", Tenant: "42", MaxUses: 1, TTL: "5m", RequirePoP: true}}},
		{"tenant dropped", []ManifestEntry{{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "invoice/*", MaxUses: 1, TTL: "5m", RequirePoP: true}}},
		{"max_uses raised", []ManifestEntry{{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "invoice/*", Tenant: "42", MaxUses: 5, TTL: "5m", RequirePoP: true}}},
		{"max_uses unlimited", []ManifestEntry{{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "invoice/*", Tenant: "42", TTL: "5m", RequirePoP: true}}},
		{"ttl longer", []ManifestEntry{{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "invoice/*", Tenant: "42", MaxUses: 1, TTL: "1h", RequirePoP: true}}},
		{"pop dropped", []ManifestEntry{{Name: "GET /invoices/:id", Action: "invoice:read", Resource: "invoice/*", Tenant: "42", MaxUses: 1, TTL: "5m"}}},
	}
	for _, tc := range widenings {
		w, err := DiffManifest(old, tc.new)
		if err != nil || len(w) == 0 {
			t.Fatalf("%s: widenings=%v err=%v", tc.name, w, err)
		}
		if err := CheckManifest(old, tc.new); !errors.Is(err, ErrManifestWidening) {
			t.Fatalf("%s: CheckManifest err=%v", tc.name, err)
		}
	}
	// JSON roundtrip + ttl seconds + strictness.
	cfg := NewCapConfig(WithCapHMACKey(capTestKey))
	_ = cfg.RecordManifest("GET /invoices/:id", CapSpec{Action: "invoice:read", Resource: "invoice/*", MaxUses: 1, TTL: 5 * time.Minute, RequirePoP: true})
	b, err := cfg.ManifestJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseManifestJSON(b)
	if err != nil || len(parsed) != 1 || parsed[0].Spec().TTL != 5*time.Minute {
		t.Fatalf("json roundtrip: %+v %v", parsed, err)
	}
	parsed, err = ParseManifestJSON([]byte(`[{"name":"x","action":"a:b","ttl":300}]`))
	if err != nil || parsed[0].Spec().TTL != 5*time.Minute {
		t.Fatalf("ttl seconds: %+v %v", parsed, err)
	}
	if _, err := ParseManifestJSON([]byte(`[{"name":"x","bogus":1}]`)); err == nil {
		t.Fatal("unknown manifest field accepted")
	}
	if _, err := ParseManifestJSON([]byte(`[{"name":"x"},{"name":"x"}]`)); err == nil {
		t.Fatal("duplicate manifest entry accepted")
	}
	bcl := cfg.ManifestBCL()
	for _, want := range []string{`route "GET /invoices/:id"`, `action = "invoice:read"`, `max_uses = 1`, `pop = true`} {
		if !strings.Contains(bcl, want) {
			t.Fatalf("BCL missing %q:\n%s", want, bcl)
		}
	}
}

func TestCapConfigResolve(t *testing.T) {
	if _, err := NewCapConfig().ResolveIssuer(); !errors.Is(err, ErrCapNoIssuer) {
		t.Fatalf("empty config err=%v", err)
	}
	both := NewCapConfig(WithCapHMACKey(capTestKey), WithCapEd25519PublicKey(make(ed25519.PublicKey, 32)))
	if _, err := both.ResolveIssuer(); err == nil {
		t.Fatal("ambiguous keys accepted")
	}
	cfg := NewCapConfig(WithCapHMACKey(capTestKey), WithCapHeader("X-Cap"), WithCapScheme("-"))
	iss, err := cfg.ResolveIssuer()
	if err != nil {
		t.Fatal(err)
	}
	iss2, _ := cfg.ResolveIssuer()
	if iss != iss2 {
		t.Fatal("issuer not cached")
	}
	// Package-level Require via default config.
	SetDefaultCapConfig(cfg)
	defer SetDefaultCapConfig(nil)
	ResetManifest()
	defer ResetManifest()
	mw := RequireNamed("GET /x", CapSpec{Action: "invoice:read", Resource: "invoice/*"})
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	c := newFakeCtx()
	c.headers["X-Cap"] = cap.Token()
	if called, err := runMW(mw, c); !called || err != nil {
		t.Fatalf("default config require: called=%v err=%v", called, err)
	}
	if len(Manifest()) != 1 {
		t.Fatalf("global manifest: %v", Manifest())
	}
}

// --- app integration ---
func TestRequireAppIntegration(t *testing.T) {
	cfg := NewCapConfig(WithCapHMACKey(capTestKey))
	iss, _ := cfg.ResolveIssuer()
	app := New()
	invoices := app.Group("/invoices", cfg.RequireNamed("GET /invoices/:id",
		CapSpec{Action: "invoice:read", Resource: "invoice/:id", Tenant: "42"}))
	invoices.Get("/:id", func(c Ctx) error {
		cap, ok := CapFromCtx(c)
		if !ok {
			return Err(500, "no cap in ctx")
		}
		return c.SendString("invoice " + c.Params("id") + " tenant " + cap.Claims().Tenant)
	})
	app.Get("/health", func(c Ctx) error { return c.SendString("ok") })

	req, _ := http.NewRequest("GET", "/health", nil)
	if resp := app.Test(req); resp.Status != 200 {
		t.Fatalf("lean route status=%d", resp.Status)
	}
	req, _ = http.NewRequest("GET", "/invoices/42", nil)
	if resp := app.Test(req); resp.Status != 401 {
		t.Fatalf("no cap status=%d body=%s", resp.Status, resp.Body)
	}
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest("GET", "/invoices/42", nil)
	req.Header.Set("Authorization", "Cap "+cap.Token())
	resp := app.Test(req)
	if resp.Status != 200 || !strings.Contains(string(resp.Body), "tenant 42") {
		t.Fatalf("with cap status=%d body=%s", resp.Status, resp.Body)
	}
}

// ---- v7.3.2 verify-path optimization: semantics pins ----

// The stack HMAC must be byte-identical to crypto/hmac for every key
// and message shape, including >64-byte keys (hashed first) and
// messages past the stack buffer (heap fallback).
func TestCapHMACMatchesStdlib(t *testing.T) {
	keys := [][]byte{
		{}, []byte("k"), capTestKey,
		bytes.Repeat([]byte{0x0b}, 64),
		bytes.Repeat([]byte{0x0b}, 65),
		bytes.Repeat([]byte{0xaa}, 131), // RFC 4231 long-key shape
	}
	msgs := [][]byte{
		{}, []byte("Hi There"), []byte("what do ya want for nothing?"),
		bytes.Repeat([]byte("x"), 2000),
	}
	for _, key := range keys {
		for _, msg := range msgs {
			m := hmac.New(sha256.New, key)
			m.Write(msg)
			want := m.Sum(nil)
			if got := hmacSign(key, msg); !bytes.Equal(got, want) {
				t.Fatalf("hmacSign keylen=%d msglen=%d mismatch", len(key), len(msg))
			}
			// Split-message form used by hmacRoot/hmacAttenuate.
			half := len(msg) / 2
			got := hmacSHA256(key, msg[:half], msg[half:])
			if !bytes.Equal(got[:], want) {
				t.Fatalf("hmacSHA256 split keylen=%d msglen=%d mismatch", len(key), len(msg))
			}
		}
	}
	// Root/attenuate forms equal HMAC over the assembled sign input,
	// including a mint-side keyID longer than the parse bound (64).
	for _, keyID := range []string{"abc", strings.Repeat("k", 64), strings.Repeat("k", 100)} {
		raw := []byte("block-bytes")
		got := hmacRoot(capTestKey, capModeHMAC, keyID, raw)
		want := hmacSign(capTestKey, rootSignInput(capModeHMAC, keyID, raw))
		if !bytes.Equal(got[:], want) {
			t.Fatalf("hmacRoot keyID len %d mismatch", len(keyID))
		}
	}
	got := hmacAttenuate(capTestKey, []byte("block"))
	if want := hmacSign(capTestKey, attenuateSignInput([]byte("block"))); !bytes.Equal(got[:], want) {
		t.Fatal("hmacAttenuate mismatch")
	}
}

func TestCapValidBytesMatchesString(t *testing.T) {
	for _, s := range []string{"", "a", "invoice/42", "a\x1fb", "a\x7fb", "a b",
		strings.Repeat("x", defaultCapStringBytes), strings.Repeat("x", defaultCapStringBytes+1)} {
		if validCapBytes([]byte(s)) != validCapString(s) {
			t.Fatalf("validCapBytes(%q) != validCapString", s)
		}
	}
	// SWAR boundary sweep: every byte value at every position in
	// strings straddling the 8-byte step, plus random strings.
	for _, n := range []int{1, 7, 8, 9, 15, 16, 17, 24, 31} {
		for pos := 0; pos < n; pos++ {
			for v := 0; v < 256; v++ {
				b := bytes.Repeat([]byte("x"), n)
				b[pos] = byte(v)
				if validCapBytes(b) != validCapString(string(b)) {
					t.Fatalf("validCapBytes len=%d pos=%d v=%d mismatch", n, pos, v)
				}
			}
		}
	}
	rng := mathrand.New(mathrand.NewSource(1))
	for i := 0; i < 2000; i++ {
		b := make([]byte, rng.Intn(40))
		rng.Read(b)
		if validCapBytes(b) != validCapString(string(b)) {
			t.Fatalf("validCapBytes random %q mismatch", b)
		}
	}
}

// Revocation fast path transitions: verify succeeds with no
// revocations (lock-free path), then each revocation kind must take
// effect for the very next Verify.
func TestCapRevocationFastPathTransitions(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	mint := func() Cap {
		c, err := iss.Mint(baseClaims(now))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Denylist transition.
	c1 := mint()
	if _, err := iss.Verify(c1.Token()); err != nil {
		t.Fatal(err)
	}
	if err := iss.RevokeCap(c1); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(c1.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("after revoke err=%v", err)
	}
	// Tenant epoch transition (other tenant unaffected).
	c2 := mint()
	if _, err := iss.Verify(c2.Token()); err != nil {
		t.Fatal(err)
	}
	iss.BumpEpoch("42")
	if _, err := iss.Verify(c2.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("after tenant bump err=%v", err)
	}
	c3 := mint() // minted at new epoch
	if _, err := iss.Verify(c3.Token()); err != nil {
		t.Fatal(err)
	}
	// Global epoch transition on a fresh issuer (fast path active).
	iss2 := hmacIssuer(t)
	c4, err := iss2.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss2.Verify(c4.Token()); err != nil {
		t.Fatal(err)
	}
	iss2.BumpEpoch("")
	if _, err := iss2.Verify(c4.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("after global bump err=%v", err)
	}
}

// Hand-crafted attenuation blocks with a valid chain: widening and
// exp<=nbf must still be rejected by Verify's fold (the latter pins
// the reduced post-fold validation).
func TestCapVerifyRejectsCraftedBlocks(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	parent, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseCapToken(parent.Token(), iss.maxTokenBytes, iss.maxCaveats)
	if err != nil {
		t.Fatal(err)
	}
	craft := func(cavs ...Caveat) string {
		block := encodeBlock(cavs, nil)
		sig := hmacSign(parsed.blocks[0].sig, attenuateSignInput(block))
		payload := encodePayload(parsed.keyID,
			[][]byte{parsed.blocks[0].raw, block},
			[][]byte{parsed.blocks[0].sig, sig})
		return capPrefixHMAC + capB64(payload)
	}
	// Widening resource.
	if _, err := iss.Verify(craft(CaveatResource("*"))); !errors.Is(err, ErrCapWidening) {
		t.Fatalf("widening resource err=%v", err)
	}
	// nbf raised past exp (baseClaims exp = now+10m).
	if _, err := iss.Verify(craft(CaveatNotBefore(now.Add(11 * time.Minute)))); !errors.Is(err, ErrCapInvalid) {
		t.Fatalf("nbf past exp err=%v", err)
	}
	// exp lowered to before an existing nbf: mint with nbf, craft exp.
	claims := baseClaims(now)
	claims.NotBefore = now.Add(time.Minute)
	nbfCap, err := iss.Mint(claims)
	if err != nil {
		t.Fatal(err)
	}
	parsed2, err := parseCapToken(nbfCap.Token(), iss.maxTokenBytes, iss.maxCaveats)
	if err != nil {
		t.Fatal(err)
	}
	block := encodeBlock([]Caveat{CaveatExpiresAt(now.Add(30 * time.Second))}, nil)
	sig := hmacSign(parsed2.blocks[0].sig, attenuateSignInput(block))
	forged := capPrefixHMAC + capB64(encodePayload(parsed2.keyID,
		[][]byte{parsed2.blocks[0].raw, block},
		[][]byte{parsed2.blocks[0].sig, sig}))
	if _, err := iss.Verify(forged); !errors.Is(err, ErrCapInvalid) {
		t.Fatalf("exp before nbf err=%v", err)
	}
	// Tampered signature byte and tampered payload byte.
	tok := parent.Token()
	raw, _ := base64.RawURLEncoding.DecodeString(tok[len(capPrefixHMAC):])
	raw[len(raw)-1] ^= 1
	if _, err := iss.Verify(capPrefixHMAC + capB64(raw)); !errors.Is(err, ErrCapSignature) {
		t.Fatalf("tampered sig err=%v", err)
	}
	raw2, _ := base64.RawURLEncoding.DecodeString(tok[len(capPrefixHMAC):])
	raw2[len(raw2)/2] ^= 1
	if _, err := iss.Verify(capPrefixHMAC + capB64(raw2)); err == nil {
		t.Fatal("tampered payload accepted")
	}
}

func TestCapExtractTokenAndSegments(t *testing.T) {
	cases := []struct {
		header, scheme, want string
		ok                   bool
	}{
		{"Cap vc1m.abc", "Cap", "vc1m.abc", true},
		{"cap vc1m.abc", "Cap", "vc1m.abc", true},
		{"CAP  vc1m.abc ", "Cap", "vc1m.abc", true},
		{"  Cap vc1m.abc  ", "Cap", "vc1m.abc", true},
		{"Cap\tvc1m.abc", "Cap", "", false},
		{"Cap", "Cap", "", false},
		{"Cap ", "Cap", "", false},
		{"Bearer vc1m.abc", "Cap", "", false},
		{"vc1m.abc", "-", "vc1m.abc", true},
		{"", "Cap", "", false},
		{"Cap vc1m.abc", "", "", false},
	}
	for _, tc := range cases {
		got, ok := extractCapToken(tc.header, tc.scheme)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("extractCapToken(%q,%q)=(%q,%v) want (%q,%v)",
				tc.header, tc.scheme, got, ok, tc.want, tc.ok)
		}
	}
	c := newFakeCtx()
	c.params["id"] = "42"
	c.params["id:extra"] = "zz"
	for pattern, want := range map[string]string{
		"invoice/:id":      "invoice/42",
		"invoice/42":       "invoice/42",
		":id":              "42",
		"a/:/b":            "a/:/b",
		"a/b:c":            "a/b:c",
		"a/:id:extra":      "a/zz",
		"a/:id/:id":        "a/42/42",
		"invoice/:missing": "invoice/",
	} {
		if got := substituteParams(pattern, c); got != want {
			t.Fatalf("substituteParams(%q)=%q want %q", pattern, got, want)
		}
		if got := substituteSegments(pattern, parseParamSegments(pattern), c); got != want {
			t.Fatalf("substituteSegments(%q)=%q want %q", pattern, got, want)
		}
	}
}

// Parallel Verify/Require with concurrent unrelated revocations:
// exercises the revocation fast path, RWMutex readers and the use
// registry under -race.
func TestCapVerifyRequireConcurrent(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	claims := baseClaims(now)
	claims.MaxUses = 1_000_000
	claims.RatePerMin = 0
	cap, err := iss.Mint(claims)
	if err != nil {
		t.Fatal(err)
	}
	token := cap.Token()
	spec := CapSpec{Action: "invoice:read", Resource: "invoice/:id", Tenant: "42"}
	handler := Require(spec, RequireIssuer(iss))(func(c Ctx) error { return nil })
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := newFakeCtx()
			c.params["id"] = "42"
			c.headers["Authorization"] = "Cap " + token
			for i := 0; i < 50; i++ {
				if _, err := iss.Verify(token); err != nil {
					t.Error(err)
					return
				}
				if err := handler(c); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = iss.Revoke("unrelated-id", now.Add(time.Hour))
			iss.BumpEpoch("other-tenant")
			_ = iss.Epoch("42")
		}
	}()
	wg.Wait()
	if _, err := iss.Verify(token); err != nil {
		t.Fatalf("verify after concurrent unrelated revocations: %v", err)
	}
}

// The single-pass verify (scan -> chain -> foldScanned) must derive
// exactly the claims the slice-based parse+foldBlocks path derives,
// for root and attenuated tokens in both modes.
func TestCapFoldScannedMatchesFoldBlocks(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	edIss, _ := edIssuer(t)
	mk := func(iss *CapIssuer) []string {
		root, err := iss.Mint(baseClaims(now))
		if err != nil {
			t.Fatal(err)
		}
		child, err := root.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(2),
			CaveatExpiresAt(now.Add(5*time.Minute)), CaveatPurpose("billing"))
		if err != nil {
			t.Fatal(err)
		}
		grand, err := child.Attenuate(CaveatMaxAmount(1000), CaveatNotBefore(now.Add(-time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		return []string{root.Token(), child.Token(), grand.Token()}
	}
	for _, tok := range append(mk(iss), mk(edIss)...) {
		parsed, err := parseCapToken(tok, defaultCapMaxTokenBytes, defaultCapMaxCaveats)
		if err != nil {
			t.Fatal(err)
		}
		want, wantCanary, err := foldBlocks(&parsed, now)
		if err != nil {
			t.Fatal(err)
		}
		var buf [8]capBlockRef
		scan, err := scanCapToken(tok, defaultCapMaxTokenBytes, defaultCapMaxCaveats, buf[:0])
		if err != nil {
			t.Fatal(err)
		}
		got, gotCanary, err := foldScanned(&scan, defaultCapMaxCaveats, now)
		if err != nil {
			t.Fatal(err)
		}
		if got != want || gotCanary != wantCanary {
			t.Fatalf("fold mismatch:\n got %+v canary=%v\nwant %+v canary=%v", got, gotCanary, want, wantCanary)
		}
	}
}

// Caveats are parsed only after the chain verifies: a malformed
// caveat under a bad signature reports ErrCapSignature, the same
// bytes under a valid chain report ErrCapInvalid.
func TestCapVerifyMalformedCaveatErrorPrecedence(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	parent, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseCapToken(parent.Token(), iss.maxTokenBytes, iss.maxCaveats)
	if err != nil {
		t.Fatal(err)
	}
	// Block with an unknown caveat kind (0x7f) and a string payload.
	block := []byte{1, 0x7f, 1, 'x'}
	sig := hmacSign(parsed.blocks[0].sig, attenuateSignInput(block))
	payload := encodePayload(parsed.keyID,
		[][]byte{parsed.blocks[0].raw, block},
		[][]byte{parsed.blocks[0].sig, sig})
	if _, err := iss.Verify(capPrefixHMAC + capB64(payload)); !errors.Is(err, ErrCapInvalid) {
		t.Fatalf("valid-chain malformed caveat err=%v, want ErrCapInvalid", err)
	}
	payload[len(payload)-1] ^= 1 // break the chain signature
	if _, err := iss.Verify(capPrefixHMAC + capB64(payload)); !errors.Is(err, ErrCapSignature) {
		t.Fatalf("bad-chain malformed caveat err=%v, want ErrCapSignature", err)
	}
}

// Previous-key tokens verify through the precomputed pad states,
// and revocation/epoch bumps take effect on the very next Verify
// (no verification cache anywhere in the path).
func TestCapVerifyPreviousKeyPadsAndRevocationImmediacy(t *testing.T) {
	now := time.Now()
	old := hmacIssuer(t, IssuerKeyID("k1"))
	capv, err := old.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	newKey := []byte("fedcba9876543210fedcba9876543210")
	iss, err := NewHMACCapIssuer(newKey, IssuerKeyID("k2"),
		IssuerPreviousHMACKey("k1", capTestKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(capv.Token()); err != nil {
		t.Fatalf("previous-key verify: %v", err)
	}
	if err := iss.Revoke(capv.Claims().ID, capv.Claims().ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(capv.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("post-revoke verify err=%v, want ErrCapRevoked", err)
	}
	fresh, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Verify(fresh.Token()); err != nil {
		t.Fatal(err)
	}
	iss.BumpEpoch("42")
	if _, err := iss.Verify(fresh.Token()); !errors.Is(err, ErrCapRevoked) {
		t.Fatalf("post-epoch-bump verify err=%v, want ErrCapRevoked", err)
	}
}

// Typed cap slot: Require storage is visible via Ext/c.Cap, clone
// retains its own copy, and pooling never leaks a cap into the
// next request.
func TestCapExtTypedSlot(t *testing.T) {
	now := time.Now()
	iss := hmacIssuer(t)
	capv, err := iss.Mint(baseClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	app := New(Config{Cells: -1})
	c := getCtx(app)
	c.setCapExt(capv)
	if got, ok := c.Ext(CapExtKey).(Cap); !ok || got.Claims().ID != capv.Claims().ID {
		t.Fatalf("Ext cap = %v", c.Ext(CapExtKey))
	}
	if got, ok := c.Ext(CapClaimsExtKey).(CapClaims); !ok || got.ID != capv.Claims().ID {
		t.Fatalf("Ext claims = %v", c.Ext(CapClaimsExtKey))
	}
	if c.Cap("invoice:read").Claims().ID != capv.Claims().ID {
		t.Fatal("c.Cap mismatch")
	}
	clone := c.Clone().(*ctx)
	putCtx(c)
	c2 := getCtx(app)
	if c2.Ext(CapExtKey) != nil || c2.Cap("").Valid() {
		t.Fatal("cap leaked across pooled ctx")
	}
	putCtx(c2)
	if clone.Cap("invoice:read").Claims().ID != capv.Claims().ID {
		t.Fatal("clone lost cap after original pooled")
	}
	// Generic SetExt with typed values routes to the slot; nil clears.
	c3 := getCtx(app)
	c3.SetExt(CapExtKey, capv)
	if c3.Cap("").Claims().ID != capv.Claims().ID {
		t.Fatal("SetExt cap not visible via c.Cap")
	}
	c3.SetExt(CapExtKey, nil)
	if c3.Ext(CapExtKey) != nil {
		t.Fatal("SetExt nil did not clear cap")
	}
	putCtx(c3)
}
