package vayu

import (
	"context"
	"runtime"
	"testing"
)

// Benchmarks for compartment overhead. These measure the opt-in
// secure path only; the lean path pays nothing.

func BenchmarkCompartmentAcquire(b *testing.B) {
	c := NewCompartment("bench-acquire", CompartmentConfig{TenantIsolation: true})
	ctx := context.Background()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		release, err := c.Acquire(ctx, "t1")
		if err != nil {
			b.Fatal(err)
		}
		release()
	}
}

func BenchmarkCompartmentFetchStub(b *testing.B) {
	c := NewCompartment("bench-fetch", CompartmentConfig{
		TenantIsolation: true, MaxEgressBytes: -1,
		EgressHosts: []string{"api.example.com"}, Fetcher: stubFetcher("pong"),
	})
	ctx := context.Background()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := c.Fetch(ctx, "t1", FetchReq{Method: "GET", URL: "https://api.example.com/v1"}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkWasmCompartmentCall: T1 guest call overhead (host-cap
// now_seconds + interpreter entry, pool checkout, memory reset).
func BenchmarkWasmCompartmentCall(b *testing.B) {
	c := NewCompartment("bench-wasm", CompartmentConfig{
		Tier: TierWASM, TenantIsolation: true, PoolSize: 4,
		Fuel: 100_000, MemoryBytes: 64 << 10,
		EgressHosts: []string{"api.example.com"}, Fetcher: stubFetcher("pong"),
	})
	if err := c.LoadWasmModule(buildGuestModule(1)); err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.CallWasm(ctx, "t1", "now_s"); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkWasmCompartmentKV: T1 guest doing kv_put+kv_get host caps.
func BenchmarkWasmCompartmentKV(b *testing.B) {
	c := NewCompartment("bench-wasm-kv", CompartmentConfig{
		Tier: TierWASM, TenantIsolation: true, PoolSize: 4,
		Fuel: 100_000, MemoryBytes: 64 << 10,
	})
	if err := c.LoadWasmModule(buildGuestModule(1)); err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.CallWasm(ctx, "t1", "kv_roundtrip"); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkProcessWorkerIPC: T2 round-trip latency (length-prefixed
// JSON over pipes, echo payload, full isolation applied).
func BenchmarkProcessWorkerIPC(b *testing.B) {
	if runtime.GOOS != "linux" {
		b.Skip("linux only")
	}
	c := NewCompartment("bench-worker", CompartmentConfig{
		Tier: TierProcess, TenantIsolation: true, EgressProxy: true,
	})
	defer c.StopWorker()
	ctx := context.Background()
	if _, err := c.StartWorker(ctx); err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"op":"echo","data":"hello compartment"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.CallWorker(ctx, "t1", payload); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkProcessWorkerHostCap: T2 call that round-trips a host-cap
// callback (kv_get) inside the call.
func BenchmarkProcessWorkerHostCap(b *testing.B) {
	if runtime.GOOS != "linux" {
		b.Skip("linux only")
	}
	c := NewCompartment("bench-worker-cap", CompartmentConfig{
		Tier: TierProcess, TenantIsolation: true, EgressProxy: true,
	})
	defer c.StopWorker()
	ctx := context.Background()
	if _, err := c.StartWorker(ctx); err != nil {
		b.Fatal(err)
	}
	payload := []byte(`{"op":"kv_get","key":"k"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.CallWorker(ctx, "t1", payload); err != nil {
			b.Fatal(err)
		}
	}
}
