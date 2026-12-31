package vayu

// Kavach P2 benchmarks: RFC 9421 verify (Ed25519/ES256) and DPoP
// verify. RFC 9421 verify uses AllowReplay to isolate signature cost
// from replay-cache cost (cache is a hashed map insert, measured
// implicitly by DPoP which requires it with pre-generated proofs).

import "testing"

func BenchmarkProofVerifyEd25519(b *testing.B) { benchProofVerify(b, ProofAlgEd25519) }
func BenchmarkProofVerifyES256(b *testing.B)   { benchProofVerify(b, ProofAlgES256) }

func benchProofVerify(b *testing.B, alg string) {
	key, err := GenerateProofKey("bench-key", alg)
	if err != nil {
		b.Fatal(err)
	}
	ring, err := NewProofKeyring(key)
	if err != nil {
		b.Fatal(err)
	}
	msg := proofTestMessage()
	headers, err := SignRequest(key, msg, SignOptions{})
	if err != nil {
		b.Fatal(err)
	}
	opts := VerifyOptions{AllowReplay: true}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := VerifyRequest(msg, headers, ring.Resolve, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkProofSignEd25519(b *testing.B) {
	key, err := GenerateProofKey("bench-key", ProofAlgEd25519)
	if err != nil {
		b.Fatal(err)
	}
	msg := proofTestMessage()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SignRequest(key, msg, SignOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDPoPVerifyEd25519(b *testing.B) {
	key, err := GenerateProofKey("bench-device", ProofAlgEd25519)
	if err != nil {
		b.Fatal(err)
	}
	thumb, err := JWKThumbprint(key.Public)
	if err != nil {
		b.Fatal(err)
	}
	// Pre-generate distinct proofs (unique jti) so replay protection
	// stays on; cycle if b.N exceeds the pool (cache sized for pool,
	// reset by using a fresh cache per cycle via index check).
	const pool = 8192
	proofs := make([]string, pool)
	for i := range proofs {
		proofs[i], err = SignDPoP(key, "POST", "https://api.example.com/v1/pay", "access-token", "")
		if err != nil {
			b.Fatal(err)
		}
	}
	opts := DPoPOptions{
		Method: "POST", URL: "https://api.example.com/v1/pay",
		AccessToken: "access-token", ExpectedThumbprint: thumb,
		Replay: NewReplayCache(pool * 2),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i > 0 && i%pool == 0 {
			opts.Replay = NewReplayCache(pool * 2)
		}
		if _, err := VerifyDPoP(proofs[i%pool], opts); err != nil {
			b.Fatal(err)
		}
	}
}
