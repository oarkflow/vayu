package vayu

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// ---- Kavach T1: WASM host-capability ABI ----
//
// Wired to the existing zero-dep interpreter (wasm.go). The guest's
// ONLY imports may be these host functions — each one is a capability
// checked against the compartment manifest/budgets/labels:
//
//	kavach.fetch(reqPtr, reqLen, outPtr, outCap) -> i32
//	    req  = JSON {"method","url","headers":{},"body":base64}
//	    out  = JSON {"status","headers":{},"body":base64}
//	    ret  = bytes written to out, or a negative status (below)
//	kavach.kv_get(keyPtr, keyLen, outPtr, outCap) -> i32
//	    ret  = value length written, or negative status
//	kavach.kv_put(keyPtr, keyLen, valPtr, valLen) -> i32 (0 = ok)
//	kavach.kv_delete(keyPtr, keyLen) -> i32 (0 = ok)
//	kavach.now_seconds() -> i64   (coarsened, >= 1s granularity)
//	kavach.log(class i32, ptr, len) -> i32 (0 = ok, label-checked)
//
// Negative status codes (host funcs cannot return Go errors through
// this interpreter, so denial is a value the guest must handle):
//
//	-1 denied (ungranted host / label / invalid key / no fetcher)
//	-2 budget exceeded
//	-3 not found (kv_get) / fetcher error (fetch)
//	-4 malformed request (bad ptr/len/JSON)
//	-5 output buffer too small
//
// Load-time rule: a module importing anything outside this ABI is
// rejected at LoadWasmModule — the guest cannot even NAME an
// ungranted host function, file, or credential.
//
// Instance model: per-tenant instance pools; an instance is checked
// out exclusively for one call; tenants never share memory or
// globals. On return to the pool, guest memory is zeroed and then
// re-initialised from the module template (data segments are part of
// the module, not tenant data) and globals are reset.
//
// Honest limits of the underlying interpreter (labelled, not hidden):
//   - memory is fixed at the module's declared size (no memory.grow
//     opcode); the cap is enforced at load and per call.
//   - fuel is per call across nested guest calls; host-call time is
//     bounded by CallTimeout/ctx only for fetch (kv/log are O(size)).
//   - a guest that never returns burns fuel, not wall-clock: the
//     interpreter checks fuel every instruction, so it terminates.

const (
	wasmStatusDenied   = -1
	wasmStatusBudget   = -2
	wasmStatusNotFound = -3
	wasmStatusBadReq   = -4
	wasmStatusTooSmall = -5
)

// wasmHostImports is the complete T1 ABI allowlist.
var wasmHostImports = map[string]bool{
	"kavach.fetch":       true,
	"kavach.kv_get":      true,
	"kavach.kv_put":      true,
	"kavach.kv_delete":   true,
	"kavach.now_seconds": true,
	"kavach.log":         true,
}

type wasmCompartmentState struct {
	mu       sync.Mutex
	template *WasmModule
	pools    map[string]chan *wasmInstance
	created  map[string]int
}

type wasmInstance struct {
	mod *WasmModule
	rt  *WasmRuntime
	// call is the in-flight call state; set only while checked out.
	call *wasmCallState
}

type wasmCallState struct {
	ctx    context.Context
	tenant string
}

// LoadWasmModule loads a guest module into a TierWASM compartment.
// Imports outside the kavach ABI and memory above the cap are
// rejected here, before any tenant runs the module.
func (c *Compartment) LoadWasmModule(data []byte) error {
	if c.cfg.Tier != TierWASM {
		return fmt.Errorf("vayu: compartment %q is %s, not T1-wasm", c.name, c.cfg.Tier)
	}
	m, err := LoadWasm(data)
	if err != nil {
		return err
	}
	for _, fn := range m.funcs {
		if fn.import_ != "" && !wasmHostImports[fn.import_] {
			return c.deny("", "wasm-load", "import "+fn.import_+" not in kavach host-cap ABI")
		}
	}
	if int64(len(m.memory)) > c.cfg.MemoryBytes {
		return c.deny("", "wasm-load",
			fmt.Sprintf("declared memory %d exceeds cap %d", len(m.memory), c.cfg.MemoryBytes))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wasm == nil {
		c.wasm = &wasmCompartmentState{pools: map[string]chan *wasmInstance{}, created: map[string]int{}}
	}
	c.wasm.mu.Lock()
	c.wasm.template = m
	// Drop pooled instances of any previous module.
	c.wasm.pools = map[string]chan *wasmInstance{}
	c.wasm.created = map[string]int{}
	c.wasm.mu.Unlock()
	return nil
}

// newWasmInstance clones the template: fresh memory (copy of initial
// data segments) and fresh globals, host funcs bound to this instance.
func (c *Compartment) newWasmInstance(template *WasmModule) *wasmInstance {
	mod := &WasmModule{
		types:   template.types,
		funcs:   template.funcs,
		exports: template.exports,
		memory:  append([]byte{}, template.memory...),
		globals: append([]uint64{}, template.globals...),
	}
	inst := &wasmInstance{mod: mod}
	inst.rt = &WasmRuntime{
		Fuel:      int(c.cfg.Fuel),
		MemoryCap: int(c.cfg.MemoryBytes),
		HostFuncs: map[string]func(args []uint64) []uint64{
			"kavach.fetch":       func(a []uint64) []uint64 { return []uint64{uint64(int64(c.hostFetch(inst, a)))} },
			"kavach.kv_get":      func(a []uint64) []uint64 { return []uint64{uint64(int64(c.hostKVGet(inst, a)))} },
			"kavach.kv_put":      func(a []uint64) []uint64 { return []uint64{uint64(int64(c.hostKVPut(inst, a)))} },
			"kavach.kv_delete":   func(a []uint64) []uint64 { return []uint64{uint64(int64(c.hostKVDelete(inst, a)))} },
			"kavach.now_seconds": func(a []uint64) []uint64 { return []uint64{uint64(c.Now().Unix())} },
			"kavach.log":         func(a []uint64) []uint64 { return []uint64{uint64(int64(c.hostLog(inst, a)))} },
		},
	}
	return inst
}

func (c *Compartment) checkoutWasm(ctx context.Context, tenant string) (*wasmInstance, error) {
	c.mu.Lock()
	st := c.wasm
	c.mu.Unlock()
	if st == nil {
		return nil, fmt.Errorf("vayu: compartment %q has no WASM module loaded", c.name)
	}
	key := c.tenantKey(tenant)
	st.mu.Lock()
	if st.template == nil {
		st.mu.Unlock()
		return nil, fmt.Errorf("vayu: compartment %q has no WASM module loaded", c.name)
	}
	pool, ok := st.pools[key]
	if !ok {
		pool = make(chan *wasmInstance, c.cfg.PoolSize)
		st.pools[key] = pool
	}
	if st.created[key] < c.cfg.PoolSize {
		st.created[key]++
		inst := c.newWasmInstance(st.template)
		st.mu.Unlock()
		return inst, nil
	}
	st.mu.Unlock()
	select {
	case inst := <-pool:
		return inst, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Compartment) checkinWasm(tenant string, inst *wasmInstance) {
	// Zero guest memory, then re-initialise from the template so the
	// next call (same tenant) sees a pristine module and no residue
	// of this call's data. Globals reset likewise.
	c.mu.Lock()
	st := c.wasm
	c.mu.Unlock()
	inst.call = nil
	if st != nil {
		st.mu.Lock()
		if st.template != nil && len(inst.mod.memory) == len(st.template.memory) {
			clear(inst.mod.memory)
			copy(inst.mod.memory, st.template.memory)
			copy(inst.mod.globals, st.template.globals)
		} else {
			clear(inst.mod.memory)
		}
		pool := st.pools[c.tenantKey(tenant)]
		st.mu.Unlock()
		if pool != nil {
			select {
			case pool <- inst:
				return
			default:
			}
		}
	}
	// Pool full/gone: drop the instance (memory already zeroed).
}

// CallWasm runs an exported guest function for a tenant under the
// compartment's concurrency budget, fuel, memory cap and CallTimeout.
func (c *Compartment) CallWasm(ctx context.Context, tenant, export string, args ...uint64) ([]uint64, error) {
	if c.cfg.Tier != TierWASM {
		return nil, fmt.Errorf("vayu: compartment %q is %s, not T1-wasm", c.name, c.cfg.Tier)
	}
	release, err := c.Acquire(ctx, tenant)
	if err != nil {
		return nil, err
	}
	defer release()
	if c.cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.CallTimeout)
		defer cancel()
	}
	inst, err := c.checkoutWasm(ctx, tenant)
	if err != nil {
		return nil, err
	}
	defer c.checkinWasm(tenant, inst)
	inst.call = &wasmCallState{ctx: ctx, tenant: tenant}
	return inst.rt.Call(inst.mod, export, args...)
}

// --- guest memory helpers (bounds-checked, overflow-safe) ---

const maxGuestString = 1 << 20

func guestBytes(inst *wasmInstance, ptr, length uint64) ([]byte, bool) {
	p, l := uint64(uint32(ptr)), uint64(uint32(length))
	if l > maxGuestString || p+l > uint64(len(inst.mod.memory)) || p+l < p {
		return nil, false
	}
	return append([]byte{}, inst.mod.memory[p:p+l]...), true
}

func guestWrite(inst *wasmInstance, ptr, capacity uint64, data []byte) int32 {
	p, cap_ := uint64(uint32(ptr)), uint64(uint32(capacity))
	if uint64(len(data)) > cap_ {
		return wasmStatusTooSmall
	}
	if p+uint64(len(data)) > uint64(len(inst.mod.memory)) {
		return wasmStatusBadReq
	}
	copy(inst.mod.memory[p:], data)
	return int32(len(data))
}

func statusForErr(err error) int32 {
	switch {
	case err == nil:
		return 0
	case strings.Contains(err.Error(), ErrBudgetExceeded.Error()):
		return wasmStatusBudget
	default:
		return wasmStatusDenied
	}
}

type wasmFetchRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    []byte            `json:"body,omitempty"`
}

type wasmFetchResponse struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
}

func (c *Compartment) hostFetch(inst *wasmInstance, a []uint64) int32 {
	if inst.call == nil || len(a) < 4 {
		return wasmStatusBadReq
	}
	raw, ok := guestBytes(inst, a[0], a[1])
	if !ok {
		return wasmStatusBadReq
	}
	var req wasmFetchRequest
	if err := json.Unmarshal(raw, &req); err != nil || req.URL == "" {
		return wasmStatusBadReq
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	resp, err := c.Fetch(inst.call.ctx, inst.call.tenant, FetchReq{
		Method: req.Method, URL: req.URL, Headers: req.Headers, Body: req.Body,
		Timeout: c.cfg.CallTimeout,
	})
	if err != nil {
		if s := statusForErr(err); s != wasmStatusDenied || strings.Contains(err.Error(), ErrCompartmentDenied.Error()) {
			return s
		}
		return wasmStatusNotFound // fetcher/transport error
	}
	out, err := json.Marshal(wasmFetchResponse{Status: resp.Status, Headers: resp.Headers, Body: resp.Body})
	if err != nil {
		return wasmStatusBadReq
	}
	return guestWrite(inst, a[2], a[3], out)
}

func (c *Compartment) hostKVGet(inst *wasmInstance, a []uint64) int32 {
	if inst.call == nil || len(a) < 4 {
		return wasmStatusBadReq
	}
	key, ok := guestBytes(inst, a[0], a[1])
	if !ok {
		return wasmStatusBadReq
	}
	v, found, err := c.KVGet(inst.call.tenant, string(key))
	if err != nil {
		return statusForErr(err)
	}
	if !found {
		return wasmStatusNotFound
	}
	return guestWrite(inst, a[2], a[3], v)
}

func (c *Compartment) hostKVPut(inst *wasmInstance, a []uint64) int32 {
	if inst.call == nil || len(a) < 4 {
		return wasmStatusBadReq
	}
	key, ok1 := guestBytes(inst, a[0], a[1])
	val, ok2 := guestBytes(inst, a[2], a[3])
	if !ok1 || !ok2 {
		return wasmStatusBadReq
	}
	return statusForErr(c.KVPut(inst.call.tenant, string(key), val))
}

func (c *Compartment) hostKVDelete(inst *wasmInstance, a []uint64) int32 {
	if inst.call == nil || len(a) < 2 {
		return wasmStatusBadReq
	}
	key, ok := guestBytes(inst, a[0], a[1])
	if !ok {
		return wasmStatusBadReq
	}
	return statusForErr(c.KVDelete(inst.call.tenant, string(key)))
}

func (c *Compartment) hostLog(inst *wasmInstance, a []uint64) int32 {
	if inst.call == nil || len(a) < 3 {
		return wasmStatusBadReq
	}
	msg, ok := guestBytes(inst, a[1], a[2])
	if !ok {
		return wasmStatusBadReq
	}
	class := LabelClass(uint32(a[0]))
	if class > LabelRestricted {
		return wasmStatusBadReq
	}
	return statusForErr(c.Log(inst.call.tenant, class, string(msg)))
}
