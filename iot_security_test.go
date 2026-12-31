package vayu

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestCoAPGuardDedupAndRateLimit(t *testing.T) {
	guard := NewCoAPGuard(CoAPGuardConfig{RatePerSec: 2, Burst: 2, DedupWindow: time.Minute})
	executions := 0
	handle := func() ([]byte, byte) {
		executions++
		return []byte("resp"), 0x45
	}
	req := CoAPGuardRequest{Type: 0, Code: 2, MID: [2]byte{0x12, 0x34}, Path: "/actuate"}
	resp, code, executed, err := guard.Process("device-1", req, handle)
	if err != nil || !executed || string(resp) != "resp" || code != 0x45 {
		t.Fatalf("first: %q %x executed=%v err=%v", resp, code, executed, err)
	}
	// Duplicate MID from same peer: cached replay, handler not re-run
	// (actuation must not happen twice), no rate budget consumed.
	for i := 0; i < 5; i++ {
		resp, _, executed, err = guard.Process("device-1", req, handle)
		if err != nil || executed || string(resp) != "resp" {
			t.Fatalf("dup %d: executed=%v err=%v", i, executed, err)
		}
	}
	if executions != 1 {
		t.Fatalf("handler executed %d times, want 1", executions)
	}
	// Same MID from a different peer is a different message.
	if _, _, executed, err := guard.Process("device-2", req, handle); err != nil || !executed {
		t.Fatalf("other peer: executed=%v err=%v", executed, err)
	}
	// Rate limit: burst 2 for device-1, one spent; one more distinct
	// MID passes, the next is limited without executing.
	req2 := req
	req2.MID = [2]byte{0x12, 0x35}
	if _, _, _, err := guard.Process("device-1", req2, handle); err != nil {
		t.Fatalf("second distinct: %v", err)
	}
	before := executions
	req3 := req
	req3.MID = [2]byte{0x12, 0x36}
	if _, code, executed, err := guard.Process("device-1", req3, handle); !errors.Is(err, ErrCoAPRateLimited) || executed || code != 0xA3 {
		t.Fatalf("rate limited: code=%x executed=%v err=%v", code, executed, err)
	}
	if executions != before {
		t.Fatal("rate-limited request executed handler")
	}
	// Guarded peer handler maps rate limit to 5.03.
	wrapped := GuardedCoAPPeerHandler(guard, func(peer PeerIdentity, r *CoAPGuardRequest, payload []byte) ([]byte, byte) {
		if peer.Identity != "device-1" {
			t.Errorf("peer identity not propagated: %+v", peer)
		}
		return []byte("ok"), 0x45
	})
	if _, code := wrapped(PeerIdentity{Identity: "device-1"}, &req3, nil); code != 0xA3 {
		t.Fatalf("wrapped rate-limit code %x", code)
	}
}

func TestPeerIdentityPropagation(t *testing.T) {
	ctx := WithPeerIdentity(context.Background(), PeerIdentity{Identity: "device-9", ForwardSecret: true})
	p, ok := PeerIdentityFromContext(ctx)
	if !ok || p.Identity != "device-9" || !p.ForwardSecret {
		t.Fatalf("context peer: %+v %v", p, ok)
	}
	app := New(Config{DisableStartupMessage: true})
	app.Get("/who", func(c Ctx) error {
		SetPeerIdentity(c, PeerIdentity{Identity: "device-9", CipherSuite: 0xc037, ForwardSecret: true})
		got, ok := PeerIdentityFromCtx(c)
		if !ok {
			return c.SendString("missing")
		}
		return c.SendString(got.Identity)
	})
	if r := app.Test(TestRequest("GET", "/who")); string(r.Body) != "device-9" {
		t.Fatalf("ctx peer propagation: %s", r.Body)
	}
}

func TestOSCOREProtectUnprotectReplay(t *testing.T) {
	secret := bytes.Repeat([]byte{3}, 32)
	alice, err := NewOSCOREContext(OSCOREConfig{MasterSecret: secret, SenderID: []byte{1}, RecipientID: []byte{2}})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewOSCOREContext(OSCOREConfig{MasterSecret: secret, SenderID: []byte{2}, RecipientID: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := alice.Protect([]byte("coap-payload"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(msg, []byte("coap-payload")) {
		t.Fatal("OSCORE message leaks plaintext")
	}
	plain, err := bob.Unprotect(msg, []byte("aad"))
	if err != nil || string(plain) != "coap-payload" {
		t.Fatalf("unprotect: %q err %v", plain, err)
	}
	if _, err := bob.Unprotect(msg, []byte("aad")); err == nil {
		t.Fatal("OSCORE replay accepted")
	}
	msg2, _ := alice.Protect([]byte("second"), []byte("aad"))
	if _, err := bob.Unprotect(msg2, []byte("wrong-aad")); err == nil {
		t.Fatal("OSCORE wrong AAD accepted")
	}
	// Reply direction works with swapped IDs.
	reply, _ := bob.Protect([]byte("ack"), nil)
	plain, err = alice.Unprotect(reply, nil)
	if err != nil || string(plain) != "ack" {
		t.Fatalf("reply unprotect: %q err %v", plain, err)
	}
}

func TestEDHOCBlockedAndTEEHooks(t *testing.T) {
	if _, err := NewEDHOCSession(EDHOCConfig{}); !errors.Is(err, ErrEDHOCBlocked) {
		t.Fatalf("EDHOC err = %v, want labelled blocked", err)
	}
	// Hook types compile and carry evidence; no implementation claims.
	var verifier TPMQuoteVerifier = func(ctx context.Context, q *TPMQuote, nonce []byte) error {
		return ErrTEEUnproven
	}
	ev := AttestationEvidence{Platform: "tpm2", Quote: &TPMQuote{PCRs: map[int][]byte{0: {1, 2, 3}}}}
	if err := verifier(context.Background(), ev.Quote, []byte("nonce")); !errors.Is(err, ErrTEEUnproven) {
		t.Fatalf("TEE hook err = %v", err)
	}
	var _ AttestationBoundKeyReleaser // interface only, no impl shipped
}
