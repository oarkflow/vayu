package vayu

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type sealTestSink struct {
	events []SecurityEvent
	fail   bool
}

func (s *sealTestSink) AppendSecurityEvent(ev SecurityEvent) error {
	if s.fail {
		return errors.New("ledger down")
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *sealTestSink) kinds() []string {
	out := make([]string, len(s.events))
	for i, e := range s.events {
		out[i] = e.Kind
	}
	return out
}

func newTestSealer(t *testing.T, opts ...SealerOption) (*Sealer, *LocalKeyring) {
	t.Helper()
	kr := NewInMemoryKeyring()
	s, err := NewSealer(kr, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s, kr
}

func approveAll(context.Context, string, string) error { return nil }

func TestSealRoundTripAndTransplantFails(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestSealer(t)
	pt := []byte("invoice total 99100 paisa")
	sealed, err := s.SealField(ctx, "tenant-42", "invoices", "amount", pt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, pt) {
		t.Fatal("plaintext present in sealed bytes")
	}
	got, err := s.OpenField(ctx, "tenant-42", "invoices", "amount", sealed)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("round trip: %v %q", err, got)
	}
	// AAD transplant: other tenant / table / field must all fail.
	for _, tc := range [][3]string{
		{"tenant-43", "invoices", "amount"},
		{"tenant-42", "payments", "amount"},
		{"tenant-42", "invoices", "note"},
	} {
		if _, err := s.OpenField(ctx, tc[0], tc[1], tc[2], sealed); err == nil {
			t.Fatalf("transplant to %v unexpectedly opened", tc)
		}
	}
	// Tamper + truncation fail.
	bad := append([]byte(nil), sealed...)
	bad[len(bad)-1] ^= 1
	if _, err := s.OpenField(ctx, "tenant-42", "invoices", "amount", bad); !errors.Is(err, ErrSealAuth) {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := s.OpenField(ctx, "tenant-42", "invoices", "amount", sealed[:10]); !errors.Is(err, ErrSealFormat) {
		t.Fatalf("truncate: %v", err)
	}
	// Fresh DEK per seal: same plaintext seals differently.
	sealed2, _ := s.SealField(ctx, "tenant-42", "invoices", "amount", pt)
	if bytes.Equal(sealed, sealed2) {
		t.Fatal("identical ciphertexts for identical plaintext")
	}
	// Subject scope is AAD-bound too.
	sub, err := s.SealFieldForSubject(ctx, "tenant-42", "cust-7", "invoices", "amount", pt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenFieldForSubject(ctx, "tenant-42", "cust-8", "invoices", "amount", sub); err == nil {
		t.Fatal("subject transplant opened")
	}
	if _, err := s.OpenField(ctx, "tenant-42", "invoices", "amount", sub); err == nil {
		t.Fatal("subject-sealed field opened as tenant-sealed")
	}
}

func TestLocalKeyringFilePermsAndTombstone(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.json")
	var reports []string
	kr, err := NewLocalKeyring(path, WithKeyringReportHook(func(m string) { reports = append(reports, m) }))
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) == 0 || !strings.Contains(reports[0], "DEVELOPMENT ONLY") {
		t.Fatalf("dev warning not reported: %v", reports)
	}
	s, _ := NewSealer(kr)
	sealed, err := s.SealField(ctx, "t1", "tbl", "f", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file perms %04o, want 0600", info.Mode().Perm())
	}
	// Reload from disk and open.
	kr2, err := NewLocalKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := NewSealer(kr2)
	if pt, err := s2.OpenField(ctx, "t1", "tbl", "f", sealed); err != nil || string(pt) != "secret" {
		t.Fatalf("reload open: %v %q", err, pt)
	}
	// Loose permissions refused.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLocalKeyring(path); err == nil {
		t.Fatal("0644 key file accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	// Destroy -> tombstone -> silent re-creation refused, explicit allowed.
	if err := kr2.DestroyKey(ctx, TenantKEKID("t1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.SealField(ctx, "t1", "tbl", "f", []byte("x")); !errors.Is(err, ErrKeyTombstoned) {
		t.Fatalf("seal after destroy: %v", err)
	}
	if err := kr2.CreateKey(ctx, TenantKEKID("t1"), false); !errors.Is(err, ErrKeyTombstoned) {
		t.Fatalf("recreate without force: %v", err)
	}
	if err := kr2.CreateKey(ctx, TenantKEKID("t1"), true); err != nil {
		t.Fatal(err)
	}
	// Old ciphertext stays dead under the fresh key.
	if _, err := s2.OpenField(ctx, "t1", "tbl", "f", sealed); err == nil {
		t.Fatal("pre-shred ciphertext opened under re-created key")
	}
}

func TestKeyRotationRewrapAndRetire(t *testing.T) {
	ctx := context.Background()
	s, kr := newTestSealer(t)
	sealed, err := s.SealField(ctx, "t1", "tbl", "f", []byte("rotate me"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.RotateTenantKey(ctx, "t1")
	if err != nil || v != 2 {
		t.Fatalf("rotate: v=%d err=%v", v, err)
	}
	// Old field still opens (v1 unwrap-only); rewrap moves it to v2.
	if _, err := s.OpenField(ctx, "t1", "tbl", "f", sealed); err != nil {
		t.Fatal(err)
	}
	rewrapped, err := s.RewrapField(ctx, "t1", "tbl", "f", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.RetireKeyVersion(ctx, TenantKEKID("t1"), 1); err != nil {
		t.Fatal(err)
	}
	if pt, err := s.OpenField(ctx, "t1", "tbl", "f", rewrapped); err != nil || string(pt) != "rotate me" {
		t.Fatalf("rewrapped open after retire: %v %q", err, pt)
	}
	if _, err := s.OpenField(ctx, "t1", "tbl", "f", sealed); err == nil {
		t.Fatal("non-rewrapped field opened after retiring its KEK version")
	}
	// New seals carry version 2 and RotateField re-seals cleanly.
	fresh, err := s.SealField(ctx, "t1", "tbl", "f", []byte("rotate me"))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := parseSealed(fresh); p.keyVersion != 2 {
		t.Fatalf("fresh seal keyVersion=%d, want 2", p.keyVersion)
	}
	rotated, err := s.RotateField(ctx, "t1", "tbl", "f", fresh)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := s.OpenField(ctx, "t1", "tbl", "f", rotated); err != nil || string(pt) != "rotate me" {
		t.Fatalf("RotateField: %v %q", err, pt)
	}
	if err := kr.RetireKeyVersion(ctx, TenantKEKID("t1"), 2); err == nil {
		t.Fatal("retired current version")
	}
}

func TestSealedStoreBlindIndexAndLabels(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestSealer(t)
	store, err := NewSealedStore(NewMemorySealedKV(), s)
	if err != nil {
		t.Fatal(err)
	}
	label := Label{Tenant: "t1", Class: LabelConfidential, Purpose: "billing"}
	fields := map[string][]byte{"email": []byte("a@example.com"), "amount": []byte("99100")}
	if err := store.PutSealed(ctx, "t1", "", "invoices", "inv-1", label, fields, "email"); err != nil {
		t.Fatal(err)
	}
	if err := store.PutSealed(ctx, "t1", "", "invoices", "inv-2", label,
		map[string][]byte{"email": []byte("b@example.com"), "amount": []byte("100")}, "email"); err != nil {
		t.Fatal(err)
	}
	raw, _ := store.GetSealedRaw(ctx, "t1", "invoices", "inv-1")
	if bytes.Contains(raw, []byte("a@example.com")) || bytes.Contains(raw, []byte("99100")) {
		t.Fatal("plaintext in stored record")
	}
	rec, err := store.GetSealed(ctx, "t1", "invoices", "inv-1")
	if err != nil || string(rec.Fields["amount"]) != "99100" || rec.Label.Class != LabelConfidential {
		t.Fatalf("get: %v %+v", err, rec)
	}
	hits, err := store.LookupByIndex(ctx, "t1", "invoices", "email", []byte("a@example.com"))
	if err != nil || len(hits) != 1 || hits[0].ID != "inv-1" {
		t.Fatalf("lookup: %v %+v", err, hits)
	}
	if hits, err := store.LookupByIndex(ctx, "t1", "invoices", "email", []byte("nobody@example.com")); err != nil || len(hits) != 0 {
		t.Fatalf("lookup miss: %v %+v", err, hits)
	}
	// Blind index is tenant-scoped: same value, other tenant, no match.
	idx1, _ := s.BlindIndex(ctx, "t1", "invoices/email", []byte("a@example.com"))
	idx2, _ := s.BlindIndex(ctx, "t2", "invoices/email", []byte("a@example.com"))
	if bytes.Equal(idx1, idx2) {
		t.Fatal("blind index not tenant-scoped")
	}
	if len(idx1) != 16 {
		t.Fatalf("blind index len %d, want default 16", len(idx1))
	}
	// Restricted into a default (Confidential-cleared) store is refused;
	// explicitly Restricted-cleared store accepts.
	restricted := Label{Tenant: "t1", Class: LabelRestricted}
	if err := store.PutSealed(ctx, "t1", "", "invoices", "inv-3", restricted, fields, ""); !errors.Is(err, ErrLabelSinkDenied) {
		t.Fatalf("restricted put: %v", err)
	}
	rstore, _ := NewSealedStore(NewMemorySealedKV(), s, WithStoreClearance(LabelRestricted))
	if err := rstore.PutSealed(ctx, "t1", "", "invoices", "inv-3", restricted, fields, ""); err != nil {
		t.Fatal(err)
	}
	// Sink-gated read: Confidential record to Internal-cleared response denied.
	if _, err := store.GetSealedForSink(ctx, "t1", "invoices", "inv-1",
		Sink{Kind: SinkResponse, Clearance: LabelInternal}); !errors.Is(err, ErrLabelSinkDenied) {
		t.Fatalf("sink-gated get: %v", err)
	}
	if _, err := store.GetSealedForSink(ctx, "t1", "invoices", "inv-1",
		Sink{Kind: SinkResponse, Clearance: LabelConfidential, Tenant: "other"}); !errors.Is(err, ErrLabelTenantMismatch) {
		t.Fatalf("cross-tenant sink get: %v", err)
	}
	// RotateAll after KEK rotation keeps records readable.
	if _, err := s.RotateTenantKey(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if n, err := store.RotateAll(ctx, "t1", "invoices"); err != nil || n != 2 {
		t.Fatalf("RotateAll: n=%d err=%v", n, err)
	}
	if rec, err := store.GetSealed(ctx, "t1", "invoices", "inv-2"); err != nil || string(rec.Fields["email"]) != "b@example.com" {
		t.Fatalf("post-rotate get: %v %+v", err, rec)
	}
}

// Gate test: seal -> backup copy -> shred -> restore-from-backup cannot open.
func TestShredSubjectErasureGate(t *testing.T) {
	ctx := context.Background()
	sink := &sealTestSink{}
	s, _ := newTestSealer(t, WithSealEventSink(sink), WithSealRequireSink(true))
	store, _ := NewSealedStore(NewMemorySealedKV(), s, WithStoreClearance(LabelRestricted))
	label := Label{Tenant: "t1", Class: LabelRestricted, Purpose: "billing"}
	if err := store.PutSealed(ctx, "t1", "cust-7", "invoices", "inv-1", label,
		map[string][]byte{"email": []byte("a@example.com"), "amount": []byte("99100")}, "email"); err != nil {
		t.Fatal(err)
	}
	// Another subject + tenant-level record must survive the shred.
	if err := store.PutSealed(ctx, "t1", "cust-8", "invoices", "inv-2", label,
		map[string][]byte{"email": []byte("b@example.com")}, "email"); err != nil {
		t.Fatal(err)
	}
	backup, err := store.GetSealedRaw(ctx, "t1", "invoices", "inv-1")
	if err != nil {
		t.Fatal(err)
	}
	// No approval / denied approval: refused, data intact.
	if err := store.ShredSubject(ctx, "t1", "cust-7", nil); !errors.Is(err, ErrShredApproval) {
		t.Fatalf("nil approval: %v", err)
	}
	deny := func(context.Context, string, string) error { return errors.New("quorum not met") }
	if err := store.ShredSubject(ctx, "t1", "cust-7", deny); !errors.Is(err, ErrShredApproval) {
		t.Fatalf("denied approval: %v", err)
	}
	if _, err := store.GetSealed(ctx, "t1", "invoices", "inv-1"); err != nil {
		t.Fatalf("record damaged by refused shred: %v", err)
	}
	// Approved shred.
	if err := store.ShredSubject(ctx, "t1", "cust-7", approveAll); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(sink.kinds()) != "[key.shred]" {
		t.Fatalf("ledger events: %v", sink.kinds())
	}
	// Restore the backup bytes: ciphertext returns, plaintext does not.
	if err := store.RestoreRaw(ctx, "t1", "invoices", "inv-1", backup); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSealed(ctx, "t1", "invoices", "inv-1"); err == nil {
		t.Fatal("restored backup opened after shred — erasure gate FAILED")
	} else if !errors.Is(err, ErrKeyDestroyed) && !errors.Is(err, ErrKeyTombstoned) {
		t.Fatalf("restored backup error kind: %v", err)
	}
	// Blind-index lookup cannot resurrect it either.
	if hits, err := store.LookupByIndex(ctx, "t1", "invoices", "email", []byte("a@example.com")); err == nil && len(hits) != 0 {
		t.Fatalf("lookup after shred: %+v", hits)
	}
	// Survivor subject unaffected; re-sealing shredded subject refused.
	if rec, err := store.GetSealed(ctx, "t1", "invoices", "inv-2"); err != nil || string(rec.Fields["email"]) != "b@example.com" {
		t.Fatalf("survivor: %v %+v", err, rec)
	}
	if _, err := s.SealFieldForSubject(ctx, "t1", "cust-7", "invoices", "email", []byte("x")); !errors.Is(err, ErrKeyTombstoned) {
		t.Fatalf("re-seal shredded subject: %v", err)
	}
}

func TestShredCoolingOffAndRequireSink(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	s, _ := newTestSealer(t, WithShredCoolingOff(time.Hour), WithSealClock(func() time.Time { return now }))
	sealed, err := s.SealFieldForSubject(ctx, "t1", "cust-1", "tbl", "f", []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	// First call starts the clock and refuses.
	if err := s.ShredSubject(ctx, "t1", "cust-1", approveAll); !errors.Is(err, ErrShredCoolingOff) {
		t.Fatalf("cooling-off first call: %v", err)
	}
	if _, err := s.OpenFieldForSubject(ctx, "t1", "cust-1", "tbl", "f", sealed); err != nil {
		t.Fatalf("data lost during cooling-off: %v", err)
	}
	now = now.Add(2 * time.Hour)
	if err := s.ShredSubject(ctx, "t1", "cust-1", approveAll); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenFieldForSubject(ctx, "t1", "cust-1", "tbl", "f", sealed); err == nil {
		t.Fatal("opened after cooling-off shred")
	}
	// Require-sink with no sink refuses upfront.
	s2, _ := newTestSealer(t, WithSealRequireSink(true))
	if _, err := s2.SealFieldForSubject(ctx, "t1", "c", "tbl", "f", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := s2.ShredSubject(ctx, "t1", "c", approveAll); !errors.Is(err, ErrSealSinkRequired) {
		t.Fatalf("require-sink: %v", err)
	}
}

func TestLabelSinkChecksAndRedaction(t *testing.T) {
	restricted := Label{Tenant: "t1", Class: LabelRestricted}
	confidential := Label{Tenant: "t1", Class: LabelConfidential}
	internal := Label{Tenant: "t1", Class: LabelInternal}
	public := Label{Tenant: "t1", Class: LabelPublic}
	// Restricted unloggable at any clearance; Confidential too.
	for _, clearance := range []LabelClass{LabelPublic, LabelInternal, LabelConfidential, LabelRestricted} {
		if err := CheckSink(restricted, clearance, SinkLog); !errors.Is(err, ErrLabelSinkDenied) {
			t.Fatalf("restricted log clearance %s: %v", clearance, err)
		}
		if err := CheckSink(confidential, clearance, SinkLog); !errors.Is(err, ErrLabelSinkDenied) {
			t.Fatalf("confidential log clearance %s: %v", clearance, err)
		}
	}
	if err := CheckSink(internal, LabelPublic, SinkLog); err != nil {
		t.Fatal(err)
	}
	// Clearance ordering on egress/cache/store/response.
	if err := CheckSink(confidential, LabelInternal, SinkEgress); !errors.Is(err, ErrLabelSinkDenied) {
		t.Fatal("confidential egress to internal sink allowed")
	}
	if err := CheckSink(confidential, LabelConfidential, SinkEgress); err != nil {
		t.Fatal(err)
	}
	if err := CheckSink(restricted, LabelConfidential, SinkCache); !errors.Is(err, ErrLabelSinkDenied) {
		t.Fatal("restricted cache at confidential clearance allowed")
	}
	if err := CheckSink(public, LabelPublic, SinkKind("carrier-pigeon")); !errors.Is(err, ErrLabelSinkDenied) {
		t.Fatal("unknown sink kind allowed")
	}
	// Tenant binding.
	if err := CheckSinkFor(confidential, Sink{Kind: SinkEgress, Clearance: LabelRestricted, Tenant: "t2"}); !errors.Is(err, ErrLabelTenantMismatch) {
		t.Fatalf("tenant binding: %v", err)
	}
	// Redaction by label.
	secret := []byte("4111-1111-1111-1111")
	for _, l := range []Label{restricted, confidential} {
		out := RedactForLog(l, secret)
		if strings.Contains(out, "4111") {
			t.Fatalf("%s redaction leaked: %s", l.Class, out)
		}
	}
	if out := RedactForLog(internal, secret); strings.Contains(out, "4111") || !strings.Contains(out, "fp=") {
		t.Fatalf("internal redaction: %s", out)
	}
	if out := RedactForLog(public, secret); out != string(secret) {
		t.Fatalf("public redaction: %s", out)
	}
	// Formatting / JSON cannot leak restricted data by accident.
	lv := NewLabelledBytes(restricted, secret)
	if s := fmt.Sprintf("%v %s %q", lv, lv, lv); strings.Contains(s, "4111") {
		t.Fatalf("formatted LabelledBytes leaked: %s", s)
	}
	if _, err := lv.MarshalJSON(); err == nil {
		t.Fatal("restricted LabelledBytes JSON-marshalled")
	}
	// Merge takes max class, rejects tenant mixing.
	merged, err := MergeLabels(internal, confidential)
	if err != nil || merged.Class != LabelConfidential {
		t.Fatalf("merge: %v %+v", err, merged)
	}
	if _, err := MergeLabels(internal, Label{Tenant: "t2", Class: LabelPublic}); err == nil {
		t.Fatal("merge across tenants allowed")
	}
}

func TestDeclassifyCapGated(t *testing.T) {
	ctx := context.Background()
	_ = ctx
	sink := &sealTestSink{}
	value := NewLabelledBytes(Label{Tenant: "t1", Class: LabelRestricted, Purpose: "billing"}, []byte("receipt total 99100"))
	good := Cap{token: "test-minted", claims: CapClaims{
		ID: "cap-1", Action: DeclassifyAction, Tenant: "t1", Subject: "billing-svc",
		Resource: "declassify/*", ExpiresAt: time.Now().Add(time.Hour),
	}}
	// Zero cap, wrong action, wrong tenant, expired: all fail.
	for name, cap := range map[string]Cap{
		"zero":         {},
		"wrong action": {token: "x", claims: CapClaims{ID: "c2", Action: "invoice:read", Tenant: "t1", ExpiresAt: time.Now().Add(time.Hour)}},
		"wrong tenant": {token: "x", claims: CapClaims{ID: "c3", Action: DeclassifyAction, Tenant: "t2", ExpiresAt: time.Now().Add(time.Hour)}},
		"expired":      {token: "x", claims: CapClaims{ID: "c4", Action: DeclassifyAction, Tenant: "t1", ExpiresAt: time.Now().Add(-time.Hour)}},
		"canary":       {token: "x", claims: CapClaims{ID: "c5", Action: DeclassifyAction, Tenant: "t1", ExpiresAt: time.Now().Add(time.Hour)}, canary: true},
	} {
		if _, err := Declassify(cap, value, LabelInternal, SinkResponse, WithDeclassifyEventSink(sink)); !errors.Is(err, ErrDeclassifyDenied) {
			t.Fatalf("%s cap declassified: %v", name, err)
		}
	}
	// Raising class via declassify is nonsense and refused.
	if _, err := Declassify(good, NewLabelledBytes(Label{Tenant: "t1", Class: LabelInternal}, []byte("x")),
		LabelRestricted, SinkStore); !errors.Is(err, ErrDeclassifyDenied) {
		t.Fatalf("raise via declassify: %v", err)
	}
	// Good cap: downgrade + ledger event.
	out, err := Declassify(good, value, LabelInternal, SinkResponse, WithDeclassifyEventSink(sink))
	if err != nil {
		t.Fatal(err)
	}
	if out.Label.Class != LabelInternal || string(out.Data) != "receipt total 99100" {
		t.Fatalf("declassified: %+v %q", out.Label, out.Data)
	}
	found := false
	for _, e := range sink.events {
		if e.Kind == "declassify" && e.Tenant == "t1" && e.Detail["from_class"] == "restricted" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no declassify ledger event: %+v", sink.events)
	}
	// Ledger failure / required-but-absent ledger: fail closed.
	if _, err := Declassify(good, value, LabelInternal, SinkResponse,
		WithDeclassifyEventSink(&sealTestSink{fail: true})); !errors.Is(err, ErrDeclassifyDenied) {
		t.Fatalf("ledger-fail declassify: %v", err)
	}
	if _, err := Declassify(good, value, LabelInternal, SinkResponse,
		WithDeclassifyRequireLedger(true)); !errors.Is(err, ErrDeclassifyDenied) {
		t.Fatalf("no-ledger declassify: %v", err)
	}
	// Generic variant.
	gv, err := DeclassifyValue(good, NewLabelledValue(value.Label, "receipt"), LabelPublic, SinkEgress,
		WithDeclassifyEventSink(sink))
	if err != nil || gv.Label.Class != LabelPublic || gv.Value != "receipt" {
		t.Fatalf("DeclassifyValue: %v %+v", err, gv)
	}
}

func TestSecureBufferZeroing(t *testing.T) {
	pool := NewSecureBufferPool(4096)
	b := pool.Get(256)
	secret := []byte("restricted-plaintext-that-must-not-survive")
	if _, err := b.Write(secret); err != nil {
		t.Fatal(err)
	}
	underlying := b.buf[:cap(b.buf)]
	b.Release()
	for i, c := range underlying {
		if c != 0 {
			t.Fatalf("byte %d not zeroed on Release", i)
		}
	}
	// Next borrower sees a clean buffer.
	b2 := pool.Get(256)
	if b2.Len() != 0 {
		t.Fatalf("borrowed buffer len %d", b2.Len())
	}
	for _, c := range b2.buf[:cap(b2.buf)] {
		if c != 0 {
			t.Fatal("borrowed buffer not zeroed")
		}
	}
	b2.Set(secret)
	b2.Reset()
	for _, c := range b2.buf[:cap(b2.buf)] {
		if c != 0 {
			t.Fatal("Reset did not zero")
		}
	}
	b2.Release()
	// Oversized buffers are discarded, not retained.
	big := pool.Get(1 << 20)
	big.Write(secret)
	big.Release()
}
