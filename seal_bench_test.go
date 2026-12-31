package vayu

import (
	"context"
	"testing"
)

// Seal/Open benchmarks. Opt-in path only — these numbers are the cost of
// asking for sealing, never a lean-path tax. Includes per-field DEK
// generation + KEK wrap/unwrap against LocalKeyring (in-process AES);
// a KMS-backed Keyring adds a network round trip per wrap/unwrap.

func benchSealer(b *testing.B) (*Sealer, context.Context) {
	b.Helper()
	s, err := NewSealer(NewInMemoryKeyring())
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.SealField(ctx, "t1", "tbl", "f", []byte("warm")); err != nil {
		b.Fatal(err)
	}
	return s, ctx
}

func BenchmarkSealField256B(b *testing.B) {
	s, ctx := benchSealer(b)
	pt := make([]byte, 256)
	b.SetBytes(256)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := s.SealField(ctx, "t1", "tbl", "f", pt)
		if err != nil {
			b.Fatal(err)
		}
		_ = out
	}
}

func BenchmarkSealField4KiB(b *testing.B) {
	s, ctx := benchSealer(b)
	pt := make([]byte, 4096)
	b.SetBytes(4096)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := s.SealField(ctx, "t1", "tbl", "f", pt)
		if err != nil {
			b.Fatal(err)
		}
		_ = out
	}
}

func BenchmarkOpenField256B(b *testing.B) {
	s, ctx := benchSealer(b)
	sealed, err := s.SealField(ctx, "t1", "tbl", "f", make([]byte, 256))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(256)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pt, err := s.OpenField(ctx, "t1", "tbl", "f", sealed)
		if err != nil {
			b.Fatal(err)
		}
		_ = pt
	}
}

func BenchmarkOpenField4KiB(b *testing.B) {
	s, ctx := benchSealer(b)
	sealed, err := s.SealField(ctx, "t1", "tbl", "f", make([]byte, 4096))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(4096)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pt, err := s.OpenField(ctx, "t1", "tbl", "f", sealed)
		if err != nil {
			b.Fatal(err)
		}
		_ = pt
	}
}

func BenchmarkBlindIndex(b *testing.B) {
	s, ctx := benchSealer(b)
	value := []byte("a@example.com")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx, err := s.BlindIndex(ctx, "t1", "invoices/email", value)
		if err != nil {
			b.Fatal(err)
		}
		_ = idx
	}
}

func BenchmarkSecureBufferPool(b *testing.B) {
	pool := NewSecureBufferPool(4096)
	payload := make([]byte, 256)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := pool.Get(256)
		_, _ = buf.Write(payload)
		buf.Release()
	}
}
