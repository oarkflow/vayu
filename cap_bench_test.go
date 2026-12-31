package vayu

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

// Kavach cap benchmarks: publish ns/op + allocs beside lean-path
// numbers; routes without Require pay none of this.

func BenchmarkCapVerifyHMAC(b *testing.B) {
	iss, _ := NewHMACCapIssuer(capTestKey)
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		b.Fatal(err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(1))
	if err != nil {
		b.Fatal(err)
	}
	token := child.Token()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := iss.Verify(token); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCapVerifyEd25519(b *testing.B) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	iss, _ := NewEd25519CapIssuer(priv)
	verifier, _ := NewEd25519CapVerifier(pub)
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		b.Fatal(err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(1))
	if err != nil {
		b.Fatal(err)
	}
	token := child.Token()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := verifier.Verify(token); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCapAttenuateHMAC(b *testing.B) {
	iss, _ := NewHMACCapIssuer(capTestKey)
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(1)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCapAttenuateEd25519(b *testing.B) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	iss, _ := NewEd25519CapIssuer(priv)
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(1)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCapMintHMAC(b *testing.B) {
	iss, _ := NewHMACCapIssuer(capTestKey)
	claims := baseClaims(time.Now())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := iss.Mint(claims); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCapCheck(b *testing.B) {
	iss, _ := NewHMACCapIssuer(capTestKey)
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := cap.Check("invoice:read", "invoice/42", "42", 100, 10); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCapRequireHMAC is the secured-route shape: header extract
// + Verify + spec check + consume + SetExt, through a fake Ctx (map
// header/ext, so it overstates the real Ctx cost equally before/after).
func BenchmarkCapRequireHMAC(b *testing.B) {
	iss, _ := NewHMACCapIssuer(capTestKey)
	claims := baseClaims(time.Now())
	claims.MaxUses = 1_000_000_000
	claims.RatePerMin = 0
	cap, err := iss.Mint(claims)
	if err != nil {
		b.Fatal(err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(1_000_000_000))
	if err != nil {
		b.Fatal(err)
	}
	spec := CapSpec{Action: "invoice:read", Resource: "invoice/:id", Tenant: "42", TTL: 15 * time.Minute}
	handler := Require(spec, RequireIssuer(iss))(func(c Ctx) error { return nil })
	c := newFakeCtx()
	c.params["id"] = "42"
	c.headers["Authorization"] = "Cap " + child.Token()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := handler(c); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCapVerifyHMACParallel(b *testing.B) {
	iss, _ := NewHMACCapIssuer(capTestKey)
	cap, err := iss.Mint(baseClaims(time.Now()))
	if err != nil {
		b.Fatal(err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(1))
	if err != nil {
		b.Fatal(err)
	}
	token := child.Token()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := iss.Verify(token); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkCapRequireHMACParallel(b *testing.B) {
	iss, _ := NewHMACCapIssuer(capTestKey)
	claims := baseClaims(time.Now())
	claims.MaxUses = 1_000_000_000
	claims.RatePerMin = 0
	cap, err := iss.Mint(claims)
	if err != nil {
		b.Fatal(err)
	}
	child, err := cap.Attenuate(CaveatResource("invoice/42"), CaveatMaxUses(1_000_000_000))
	if err != nil {
		b.Fatal(err)
	}
	spec := CapSpec{Action: "invoice:read", Resource: "invoice/:id", Tenant: "42", TTL: 15 * time.Minute}
	handler := Require(spec, RequireIssuer(iss))(func(c Ctx) error { return nil })
	token := child.Token()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		c := newFakeCtx()
		c.params["id"] = "42"
		c.headers["Authorization"] = "Cap " + token
		for pb.Next() {
			if err := handler(c); err != nil {
				b.Fatal(err)
			}
		}
	})
}
