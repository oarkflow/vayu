package vayu

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Re-exec hooks: the T2 worker is this test binary re-executed, and
// the self-sandbox enforce test runs in a child (enforce is
// irreversible, so it must never run in the test runner itself).
func init() {
	if os.Getenv("VAYU_KAVACH_SELFSANDBOX_TEST") != "" {
		os.Exit(runSelfSandboxChild())
	}
	MaybeRunCompartmentWorker(testWorkerHandler)
	if os.Getenv(workerEnvGuard) == "1" {
		os.Exit(0)
	}
}

func runSelfSandboxChild() int {
	dataDir := os.Getenv("VAYU_KAVACH_SELFSANDBOX_TEST")
	rep, err := ApplySelfSandbox(SelfSandboxConfig{
		Mode: SandboxEnforce, DataDir: dataDir, MaxOpenFiles: 512,
	})
	out := map[string]any{"report": rep.String()}
	if err != nil {
		out["error"] = err.Error()
	}
	if _, err := os.ReadFile("/etc/hostname"); err != nil {
		out["etc_denied"] = true
	} else {
		out["etc_denied"] = false
	}
	if err := os.WriteFile(filepath.Join(dataDir, "probe.txt"), []byte("ok"), 0o644); err != nil {
		out["data_write"] = err.Error()
	} else if b, err := os.ReadFile(filepath.Join(dataDir, "probe.txt")); err == nil && string(b) == "ok" {
		out["data_write"] = "ok"
	}
	enc, _ := json.Marshal(out)
	fmt.Println(string(enc))
	if err != nil {
		return 3
	}
	return 0
}

// testWorkerHandler is the T2 worker code under test.
func testWorkerHandler(ctx context.Context, caps *WorkerCaps, tenant string, payload []byte) ([]byte, error) {
	var req struct {
		Op   string `json:"op"`
		URL  string `json:"url"`
		Path string `json:"path"`
		Key  string `json:"key"`
		Val  string `json:"val"`
		MS   int    `json:"ms"`
	}
	_ = json.Unmarshal(payload, &req)
	reply := func(m map[string]any) ([]byte, error) { return json.Marshal(m) }
	switch req.Op {
	case "echo":
		return payload, nil
	case "fetch":
		resp, err := caps.Fetch(ctx, FetchReq{Method: "GET", URL: req.URL})
		if err != nil {
			return reply(map[string]any{"error": err.Error()})
		}
		return reply(map[string]any{"status": resp.Status, "body": string(resp.Body)})
	case "kv_put":
		err := caps.KVPut(req.Key, []byte(req.Val))
		if err != nil {
			return reply(map[string]any{"error": err.Error()})
		}
		return reply(map[string]any{"ok": true})
	case "kv_get":
		v, found, err := caps.KVGet(req.Key)
		if err != nil {
			return reply(map[string]any{"error": err.Error()})
		}
		return reply(map[string]any{"found": found, "val": string(v)})
	case "readfile":
		b, err := os.ReadFile(req.Path)
		if err != nil {
			return reply(map[string]any{"error": err.Error()})
		}
		return reply(map[string]any{"data": string(b)})
	case "dial":
		conn, err := net.DialTimeout("tcp", req.URL, 2*time.Second)
		if err != nil {
			return reply(map[string]any{"error": err.Error()})
		}
		conn.Close()
		return reply(map[string]any{"ok": true})
	case "exec":
		err := exec.Command("/bin/true").Run()
		if err != nil {
			return reply(map[string]any{"error": err.Error()})
		}
		return reply(map[string]any{"ok": true})
	case "env":
		return reply(map[string]any{"secret": os.Getenv("VAYU_TEST_SECRET"),
			"keys": envKeys()})
	case "log":
		err := caps.Log(LabelRestricted, "should be denied")
		if err != nil {
			return reply(map[string]any{"error": err.Error()})
		}
		return reply(map[string]any{"ok": true})
	case "sleep":
		time.Sleep(time.Duration(req.MS) * time.Millisecond)
		return reply(map[string]any{"ok": true})
	case "now":
		return reply(map[string]any{"now": caps.Now().Unix()})
	}
	return reply(map[string]any{"error": "unknown op"})
}

func envKeys() []string {
	var out []string
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		out = append(out, k)
	}
	return out
}

type recordingSink struct {
	mu     sync.Mutex
	events []SecurityEvent
}

func (s *recordingSink) AppendSecurityEvent(ev SecurityEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return nil
}
func (s *recordingSink) kinds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.events {
		out = append(out, e.Kind)
	}
	return out
}

func stubFetcher(body string) EgressFetcher {
	return func(ctx context.Context, req FetchReq) (FetchResp, error) {
		return FetchResp{Status: 200, Body: []byte(body)}, nil
	}
}

func TestCompartmentEgressManifest(t *testing.T) {
	sink := &recordingSink{}
	c := NewCompartment("egress", CompartmentConfig{
		EgressHosts: []string{"api.example.com", "*.svc.example.com", "http://plain.example.com:8080"},
		Fetcher:     stubFetcher("ok"),
		Sink:        sink,
	})
	ctx := context.Background()
	allowed := []string{
		"https://api.example.com/v1",
		"https://api.example.com:443/v1",
		"https://a.svc.example.com/",
		"http://plain.example.com:8080/x",
	}
	for _, u := range allowed {
		if _, err := c.Fetch(ctx, "t1", FetchReq{Method: "GET", URL: u}); err != nil {
			t.Errorf("allowed %s denied: %v", u, err)
		}
	}
	denied := []string{
		"https://evil.example.com/",          // ungranted host
		"http://api.example.com/",            // scheme downgrade
		"https://api.example.com:8443/",      // non-manifest port
		"https://svc.example.com/",           // wildcard needs a label
		"https://user:pass@api.example.com/", // credentials in URL
		"https://api.example.com.evil.com/",  // suffix trick
		"file:///etc/passwd",                 // scheme
		"https://169.254.169.254/latest/",    // metadata
	}
	for _, u := range denied {
		if _, err := c.Fetch(ctx, "t1", FetchReq{Method: "GET", URL: u}); !errors.Is(err, ErrCompartmentDenied) {
			t.Errorf("denied %s: got %v, want ErrCompartmentDenied", u, err)
		}
	}
	// No fetcher = no egress, even for manifest hosts (fail closed).
	c2 := NewCompartment("egress2", CompartmentConfig{EgressHosts: []string{"api.example.com"}})
	if _, err := c2.Fetch(ctx, "t1", FetchReq{URL: "https://api.example.com/"}); !errors.Is(err, ErrCompartmentDenied) {
		t.Errorf("nil fetcher: got %v, want denied", err)
	}
	if len(sink.kinds()) == 0 {
		t.Error("denials produced no security events")
	}
}

func TestCompartmentKVNamespaceIsolation(t *testing.T) {
	shared := NewMemoryStore()
	a := NewCompartment("a", CompartmentConfig{TenantIsolation: true, Store: shared})
	b := NewCompartment("b", CompartmentConfig{TenantIsolation: true, Store: shared})
	if err := a.KVPut("tenant1", "aws-secret-key", []byte("s3cr3t")); err != nil {
		t.Fatal(err)
	}
	// Same key name, other tenant / other compartment: not found.
	if _, found, _ := a.KVGet("tenant2", "aws-secret-key"); found {
		t.Error("tenant2 read tenant1's key")
	}
	if _, found, _ := b.KVGet("tenant1", "aws-secret-key"); found {
		t.Error("compartment b read compartment a's key")
	}
	// Namespace-spelling attacks via crafted keys stay inside.
	if err := a.KVPut("tenant2", "\x00a\x00tenant1\x00aws-secret-key", []byte("x")); err == nil {
		t.Error("NUL key accepted")
	}
	if v, found, _ := a.KVGet("tenant1", "aws-secret-key"); !found || string(v) != "s3cr3t" {
		t.Error("owner cannot read own key")
	}
}

func TestCompartmentBudgetsNoisyTenant(t *testing.T) {
	c := NewCompartment("budgets", CompartmentConfig{
		TenantIsolation: true, MaxConcurrency: 2, MaxTotalConcurrency: 3,
		MaxEgressBytes: 100, BudgetWindow: time.Hour,
		EgressHosts: []string{"api.example.com"}, Fetcher: stubFetcher(strings.Repeat("x", 60)),
		MaxKVBytes: 10,
	})
	// Noisy tenant fills its own concurrency; other tenant unaffected.
	r1, err := c.TryAcquire("noisy")
	if err != nil {
		t.Fatal(err)
	}
	r2, _ := c.TryAcquire("noisy")
	if _, err := c.TryAcquire("noisy"); !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("noisy third acquire: %v", err)
	}
	r3, err := c.TryAcquire("quiet")
	if err != nil {
		t.Errorf("quiet tenant blocked by noisy tenant: %v", err)
	}
	r1()
	r2()
	r3()
	// Egress budget per tenant.
	ctx := context.Background()
	if _, err := c.Fetch(ctx, "noisy", FetchReq{URL: "https://api.example.com/"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Fetch(ctx, "noisy", FetchReq{URL: "https://api.example.com/"}); !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("noisy egress over budget: %v", err)
	}
	if _, err := c.Fetch(ctx, "quiet", FetchReq{URL: "https://api.example.com/"}); err != nil {
		t.Errorf("quiet egress blocked by noisy budget: %v", err)
	}
	// KV budget.
	if err := c.KVPut("noisy", "k", []byte("12345678901")); !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("kv over budget: %v", err)
	}
	if err := c.KVPut("quiet", "k", []byte("12345")); err != nil {
		t.Errorf("quiet kv: %v", err)
	}
}

func TestCompartmentLogLabel(t *testing.T) {
	var lines []string
	c := NewCompartment("logs", CompartmentConfig{
		LogClearance: LabelInternal,
		LogFunc: func(tenant string, class LabelClass, msg string) {
			lines = append(lines, msg)
		},
	})
	if err := c.Log("t", LabelInternal, "fine"); err != nil {
		t.Error(err)
	}
	if err := c.Log("t", LabelRestricted, "secret"); !errors.Is(err, ErrCompartmentDenied) {
		t.Errorf("restricted log: %v", err)
	}
	if len(lines) != 1 {
		t.Errorf("lines = %v", lines)
	}
}

// --- hand-built WASM guest ---

func leb(n uint64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if n != 0 {
			out = append(out, b|0x80)
		} else {
			return append(out, b)
		}
	}
}
func sleb(n int64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if (n == 0 && b&0x40 == 0) || (n == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}
func wasmSection(id byte, body []byte) []byte {
	return append(append([]byte{id}, leb(uint64(len(body)))...), body...)
}
func wasmVec(items ...[]byte) []byte {
	out := leb(uint64(len(items)))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}
func wasmName(s string) []byte { return append(leb(uint64(len(s))), s...) }
func i32c(n int64) []byte      { return append([]byte{0x41}, sleb(n)...) }

// buildGuestModule assembles a guest importing only the kavach ABI.
func buildGuestModule(memPages int) []byte {
	goodJSON := `{"method":"GET","url":"https://api.example.com/v1"}`
	evilJSON := `{"method":"GET","url":"https://evil.example.com/"}`
	// types: 0 ()->i32, 1 (i32x4)->i32, 2 (i32,i32)->i32, 3 ()->i64, 4 (i32x3)->i32
	types := wasmVec(
		[]byte{0x60, 0x00, 0x01, 0x7f},
		[]byte{0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f},
		[]byte{0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f},
		[]byte{0x60, 0x00, 0x01, 0x7e},
		[]byte{0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f},
	)
	imp := func(name string, typeIdx byte) []byte {
		return append(append(append(wasmName("kavach"), wasmName(name)...), 0x00), typeIdx)
	}
	imports := wasmVec(
		imp("fetch", 1), imp("kv_get", 1), imp("kv_put", 1),
		imp("kv_delete", 2), imp("now_seconds", 3), imp("log", 4),
	) // func idx 0..5
	call := func(idx byte) []byte { return []byte{0x10, idx} }
	// defined funcs (idx 6..): kv_roundtrip, kv_get_only, fetch_good,
	// fetch_evil, log_restricted, log_public, now_s, spin,
	// write_marker, read_marker
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	bodies := [][]byte{
		// kv_put(100,8,120,5); drop; kv_get(100,8,1000,64)*1000+mem[1000]
		cat(i32c(100), i32c(8), i32c(120), i32c(5), call(2), []byte{0x1a},
			i32c(100), i32c(8), i32c(1000), i32c(64), call(1),
			i32c(1000), []byte{0x6c}, i32c(1000), []byte{0x2d, 0x00, 0x00, 0x6a}),
		cat(i32c(100), i32c(8), i32c(1000), i32c(64), call(1)),
		cat(i32c(200), i32c(int64(len(goodJSON))), i32c(1000), i32c(512), call(0)),
		cat(i32c(400), i32c(int64(len(evilJSON))), i32c(1000), i32c(512), call(0)),
		cat(i32c(3), i32c(600), i32c(2), call(5)),
		cat(i32c(0), i32c(600), i32c(2), call(5)),
		call(4),
		[]byte{0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00}, // loop br 0; i32.const 0
		cat(i32c(1000), i32c(0xAB), []byte{0x3a, 0x00, 0x00},
			i32c(1000), []byte{0x2d, 0x00, 0x00}),
		cat(i32c(1000), []byte{0x2d, 0x00, 0x00}),
	}
	names := []string{"kv_roundtrip", "kv_get_only", "fetch_good", "fetch_evil",
		"log_restricted", "log_public", "now_s", "spin", "write_marker", "read_marker"}
	funcTypes := make([][]byte, len(bodies))
	codeItems := make([][]byte, len(bodies))
	exportItems := make([][]byte, len(bodies))
	for i, body := range bodies {
		ti := byte(0)
		if names[i] == "now_s" {
			ti = 3
		}
		funcTypes[i] = []byte{ti}
		full := append([]byte{0x00}, body...) // 0 locals
		full = append(full, 0x0b)
		codeItems[i] = append(leb(uint64(len(full))), full...)
		exportItems[i] = append(append(wasmName(names[i]), 0x00), byte(6+i))
	}
	dataSeg := func(off int64, s string) []byte {
		out := []byte{0x00}
		out = append(out, i32c(off)...)
		out = append(out, 0x0b)
		out = append(out, leb(uint64(len(s)))...)
		return append(out, s...)
	}
	mod := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	mod = append(mod, wasmSection(1, types)...)
	mod = append(mod, wasmSection(2, imports)...)
	mod = append(mod, wasmSection(3, wasmVec(funcTypes...))...)
	mod = append(mod, wasmSection(5, wasmVec([]byte{0x00, byte(memPages)}))...)
	mod = append(mod, wasmSection(7, wasmVec(exportItems...))...)
	mod = append(mod, wasmSection(10, wasmVec(codeItems...))...)
	mod = append(mod, wasmSection(11, wasmVec(
		dataSeg(100, "greeting"), dataSeg(120, "hello"),
		dataSeg(200, goodJSON), dataSeg(400, evilJSON), dataSeg(600, "hi"),
	))...)
	return mod
}

func TestWasmCompartmentCaps(t *testing.T) {
	c := NewCompartment("wasm", CompartmentConfig{
		Tier: TierWASM, TenantIsolation: true, PoolSize: 1,
		Fuel: 100_000, MemoryBytes: 64 << 10,
		EgressHosts: []string{"api.example.com"}, Fetcher: stubFetcher("pong"),
	})
	if err := c.LoadWasmModule(buildGuestModule(1)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	call := func(tenant, export string) uint64 {
		t.Helper()
		res, err := c.CallWasm(ctx, tenant, export)
		if err != nil {
			t.Fatalf("%s/%s: %v", tenant, export, err)
		}
		if len(res) != 1 {
			t.Fatalf("%s/%s: %v", tenant, export, res)
		}
		return res[0]
	}
	if got := call("t1", "kv_roundtrip"); got != 5*1000+'h' {
		t.Errorf("kv_roundtrip = %d, want %d", got, 5*1000+'h')
	}
	// Cross-tenant: t2 cannot see t1's KV (status -3 as u64).
	if got := int64(call("t2", "kv_get_only")); got != -3 {
		t.Errorf("cross-tenant kv_get = %d, want -3", got)
	}
	if got := int64(call("t1", "fetch_good")); got <= 0 {
		t.Errorf("fetch_good = %d, want >0 bytes", got)
	}
	if got := int64(call("t1", "fetch_evil")); got != -1 {
		t.Errorf("fetch_evil = %d, want -1 denied", got)
	}
	if got := int64(call("t1", "log_restricted")); got != -1 {
		t.Errorf("log_restricted = %d, want -1", got)
	}
	if got := int64(call("t1", "log_public")); got != 0 {
		t.Errorf("log_public = %d, want 0", got)
	}
	now := int64(call("t1", "now_s"))
	if diff := time.Now().Unix() - now; diff < 0 || diff > 2 {
		t.Errorf("now_s = %d, off by %ds", now, diff)
	}
	// Memory zeroed on pool return (pool size 1, same tenant).
	if got := call("t1", "write_marker"); got != 0xAB {
		t.Errorf("write_marker = %d", got)
	}
	if got := call("t1", "read_marker"); got != 0 {
		t.Errorf("memory residue after pool return: read_marker = %d, want 0", got)
	}
	// Fuel exhaustion terminates a spinning guest.
	if _, err := c.CallWasm(ctx, "t1", "spin"); err == nil ||
		!strings.Contains(err.Error(), "fuel") {
		t.Errorf("spin: %v, want fuel exhaustion", err)
	}
	// Oversized declared memory rejected at load.
	c2 := NewCompartment("wasm2", CompartmentConfig{Tier: TierWASM, MemoryBytes: 64 << 10})
	if err := c2.LoadWasmModule(buildGuestModule(2)); !errors.Is(err, ErrCompartmentDenied) {
		t.Errorf("oversized memory load: %v", err)
	}
}

func TestWasmCompartmentRejectsUngrantedImport(t *testing.T) {
	// Module importing env.read_file: guest cannot even name it.
	types := wasmVec([]byte{0x60, 0x00, 0x01, 0x7f})
	imports := wasmVec(append(append(append(wasmName("env"), wasmName("read_file")...), 0x00), 0x00))
	mod := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	mod = append(mod, wasmSection(1, types)...)
	mod = append(mod, wasmSection(2, imports)...)
	c := NewCompartment("wasm3", CompartmentConfig{Tier: TierWASM})
	if err := c.LoadWasmModule(mod); !errors.Is(err, ErrCompartmentDenied) {
		t.Errorf("ungranted import load: %v, want denied", err)
	}
}

func TestProcessCompartmentIsolation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("T2 OS isolation is Linux-only; report honesty covered elsewhere")
	}
	t.Setenv("VAYU_TEST_SECRET", "parent-secret-value")
	c := NewCompartment("worker", CompartmentConfig{
		Tier: TierProcess, TenantIsolation: true, EgressProxy: true,
		EgressHosts: []string{"api.example.com"}, Fetcher: stubFetcher("pong"),
		CallTimeout: 10 * time.Second,
	})
	defer c.StopWorker()
	w, err := c.StartWorker(context.Background())
	if err != nil {
		t.Fatalf("StartWorker: %v", err)
	}
	rep := w.IsolationReport()
	t.Log("\n" + rep.String())
	for _, mech := range []string{"landlock", "seccomp", "no-new-privs",
		"namespaces", "netns-egress", "rlimits"} {
		if !rep.Enforced(mech) {
			t.Errorf("mechanism %s not enforced:\n%s", mech, rep.String())
		}
	}
	call := func(tenant, payload string) map[string]any {
		t.Helper()
		out, err := c.CallWorker(context.Background(), tenant, []byte(payload))
		if err != nil {
			t.Fatalf("CallWorker %s: %v", payload, err)
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("reply %s: %v", out, err)
		}
		return m
	}
	if m := call("t1", `{"op":"echo","x":1}`); m["x"] != float64(1) {
		t.Errorf("echo: %v", m)
	}
	// Worker cannot name a file.
	if m := call("t1", `{"op":"readfile","path":"/etc/hostname"}`); m["error"] == nil {
		t.Errorf("worker read /etc/hostname: %v", m)
	}
	// Worker cannot dial out (netns + seccomp).
	if m := call("t1", `{"op":"dial","url":"1.1.1.1:443"}`); m["error"] == nil {
		t.Errorf("worker dialed out: %v", m)
	}
	if m := call("t1", `{"op":"dial","url":"127.0.0.1:9"}`); m["error"] == nil {
		t.Errorf("worker dialed loopback: %v", m)
	}
	// Worker cannot exec.
	if m := call("t1", `{"op":"exec"}`); m["error"] == nil {
		t.Errorf("worker exec'd: %v", m)
	}
	// Parent env credentials do not leak in.
	if m := call("t1", `{"op":"env"}`); m["secret"] != "" {
		t.Errorf("worker env leaked secret: %v", m)
	}
	// Host-cap fetch: manifest only.
	if m := call("t1", `{"op":"fetch","url":"https://evil.example.com/"}`); m["error"] == nil {
		t.Errorf("worker fetched ungranted host: %v", m)
	}
	if m := call("t1", `{"op":"fetch","url":"https://api.example.com/"}`); m["body"] != "pong" {
		t.Errorf("worker manifest fetch: %v", m)
	}
	// KV tenant isolation through the worker.
	call("t1", `{"op":"kv_put","key":"k","val":"v1"}`)
	if m := call("t2", `{"op":"kv_get","key":"k"}`); m["found"] == true {
		t.Errorf("cross-tenant kv via worker: %v", m)
	}
	if m := call("t1", `{"op":"kv_get","key":"k"}`); m["val"] != "v1" {
		t.Errorf("kv via worker: %v", m)
	}
	// Label-checked log.
	if m := call("t1", `{"op":"log"}`); m["error"] == nil {
		t.Errorf("worker logged Restricted: %v", m)
	}
}

func TestProcessWorkerCgroupReport(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	c := NewCompartment("cgrouped", CompartmentConfig{
		Tier: TierProcess, EgressProxy: true,
		MemoryBytes: 256 << 20, CPUMaxPercent: 50,
		AllowDegradedIsolation: true, // report, don't fail, if undelegated
	})
	defer c.StopWorker()
	w, err := c.StartWorker(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rep := w.IsolationReport()
	t.Log("\n" + rep.String())
	found := false
	for _, e := range rep.Entries {
		if strings.HasPrefix(e.Mechanism, "cgroup") {
			found = true
			if e.Status != "enforced" && e.Status != "unavailable" && e.Status != "failed" {
				t.Errorf("cgroup entry status %q not honest", e.Status)
			}
		}
	}
	if !found {
		t.Error("no cgroup entries in report despite configured limits")
	}
}

func TestProcessWorkerTimeoutAndRestart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	c := NewCompartment("slow", CompartmentConfig{
		Tier: TierProcess, CallTimeout: 300 * time.Millisecond, RestartWorker: true,
	})
	defer c.StopWorker()
	if _, err := c.CallWorker(context.Background(), "t", []byte(`{"op":"sleep","ms":5000}`)); err == nil {
		t.Fatal("sleep call should time out")
	}
	out, err := c.CallWorker(context.Background(), "t", []byte(`{"op":"echo","ok":true}`))
	if err != nil {
		t.Fatalf("after restart: %v", err)
	}
	if !strings.Contains(string(out), "ok") {
		t.Errorf("echo after restart: %s", out)
	}
}

func TestSelfSandboxAudit(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	rep, err := app.SelfSandbox(SelfSandboxConfig{Mode: SandboxAudit, DataDir: "/tmp/data"})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + rep.String())
	// Audit changed nothing: we can still read the filesystem.
	if _, err := os.ReadFile("/etc/hostname"); err != nil && runtime.GOOS == "linux" {
		t.Errorf("audit mode restricted the process: %v", err)
	}
	found := false
	for _, e := range rep.Entries {
		if e.Status == "audit-only" {
			found = true
		}
		if e.Status == "enforced" {
			t.Errorf("audit claimed enforced: %+v", e)
		}
	}
	if !found && runtime.GOOS == "linux" {
		t.Error("audit report has no audit-only entries")
	}
}

func TestSelfSandboxEnforceSubprocess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	dataDir := t.TempDir()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "VAYU_KAVACH_SELFSANDBOX_TEST="+dataDir)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("child output %s: %v", out, err)
	}
	t.Log(m["report"])
	if m["etc_denied"] != true {
		t.Errorf("enforce: /etc/hostname readable: %v", m)
	}
	if m["data_write"] != "ok" {
		t.Errorf("enforce: data dir not writable: %v", m)
	}
}

func TestAdminListenerMTLSAndCap(t *testing.T) {
	caCert, caKey, pool := makeTestCA(t)
	serverCert := makeTestCert(t, caCert, caKey, "localhost", true)
	clientCert := makeTestCert(t, caCert, caKey, "admin-client", false)
	app := New(Config{DisableStartupMessage: true})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "admin-ok")
	})
	// Downgrade refused: no client-auth in TLS config.
	if _, _, err := app.StartAdmin(AdminConfig{
		Addr: "127.0.0.1:0", Handler: handler,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{serverCert}},
	}); err == nil {
		t.Error("admin without mTLS config accepted")
	}
	ln, srv, err := app.StartAdmin(AdminConfig{
		Addr: "127.0.0.1:0", Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
		},
		CapCheck: func(ctx context.Context, peer *x509.Certificate, token string) bool {
			return peer != nil && peer.Subject.CommonName == "admin-client" && token == "cap-token"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	url := "https://" + ln.Addr().String() + "/"
	get := func(cert *tls.Certificate, token string) (int, error) {
		tc := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
		if cert != nil {
			tc.Certificates = []tls.Certificate{*cert}
		}
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tc},
			Timeout: 5 * time.Second}
		req, _ := http.NewRequest("GET", url, nil)
		if token != "" {
			req.Header.Set("X-Kavach-Cap", token)
		}
		resp, err := cl.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	if _, err := get(nil, "cap-token"); err == nil {
		t.Error("no client cert: request succeeded")
	}
	if code, err := get(&clientCert, ""); err != nil || code != 403 {
		t.Errorf("cert without cap: code=%d err=%v, want 403", code, err)
	}
	if code, err := get(&clientCert, "wrong"); err != nil || code != 403 {
		t.Errorf("cert with wrong cap: code=%d err=%v, want 403", code, err)
	}
	if code, err := get(&clientCert, "cap-token"); err != nil || code != 200 {
		t.Errorf("cert + cap: code=%d err=%v, want 200", code, err)
	}
}

func makeTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return cert, key, pool
}

func makeTestCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, server bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestSignedConfigReload(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	var applied []string
	r := &SignedConfigReloader{Pub: pub, KeyID: "ops-1", Sink: sink,
		Apply: func(p []byte) error { applied = append(applied, string(p)); return nil }}
	good := SignConfigBundle(priv, "ops-1", 2, []byte("config-v2"))
	if err := r.Reload(good); err != nil {
		t.Fatal(err)
	}
	// Tampered payload: verify fails, apply never runs.
	bad := SignConfigBundle(priv, "ops-1", 3, []byte("config-v3"))
	bad.Payload = []byte("evil")
	if err := r.Reload(bad); err == nil {
		t.Error("tampered bundle applied")
	}
	// Rollback refused even with valid signature.
	old := SignConfigBundle(priv, "ops-1", 1, []byte("config-v1"))
	if err := r.Reload(old); err == nil {
		t.Error("rollback bundle applied")
	}
	// Wrong key.
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	wrong := SignConfigBundle(priv2, "ops-1", 4, []byte("config-v4"))
	if err := r.Reload(wrong); err == nil {
		t.Error("wrong-key bundle applied")
	}
	if len(applied) != 1 || applied[0] != "config-v2" {
		t.Errorf("applied = %v, want only config-v2", applied)
	}
	kinds := sink.kinds()
	if len(kinds) != 4 || kinds[0] != "config.change" {
		t.Errorf("events = %v", kinds)
	}
}

func TestIsolationReportHonesty(t *testing.T) {
	t0 := NewCompartment("t0", CompartmentConfig{})
	if !strings.Contains(t0.IsolationReport().String(), "trusted code only") {
		t.Error("T0 report must state in-process trust honestly")
	}
	t2 := NewCompartment("t2", CompartmentConfig{Tier: TierProcess, EgressProxy: true})
	rep := t2.IsolationReport()
	t.Log("\n" + rep.String())
	if rep.Enforced("landlock") {
		t.Error("not-started worker claimed landlock enforced")
	}
	if runtime.GOOS == "linux" {
		found := false
		for _, e := range rep.Entries {
			if e.Mechanism == "landlock" && e.Status == "available" {
				found = true
			}
		}
		if !found {
			t.Error("linux probe should report landlock available")
		}
	}
	// App registry + duplicate definition panics.
	app := New(Config{DisableStartupMessage: true})
	c := app.Compartment("reports", CompartmentTier(TierWASM),
		CompartmentFuel(1000), CompartmentEgress("api.example.com:443"),
		CompartmentTenantIsolation(true))
	if c.Tier() != TierWASM || len(app.Compartments()) != 1 {
		t.Error("app compartment registry broken")
	}
	defer func() {
		if recover() == nil {
			t.Error("duplicate compartment definition did not panic")
		}
	}()
	app.Compartment("reports")
}
