package vayu

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---- Kavach P4: compartments (tiered isolation, honestly labelled) ----
//
// A Compartment is a shared-nothing execution boundary for tenant /
// plugin / agent / workflow code. Three tiers:
//
//	T0 TierCaps    caps + labels in-process (first-party trusted code;
//	               Go cannot sandbox in-process code and we do not
//	               pretend otherwise)
//	T1 TierWASM    existing zero-dep WASM interpreter; the guest's only
//	               imports are host functions that are capabilities
//	               (compartment_wasm.go)
//	T2 TierProcess worker process: Landlock + seccomp + namespaces +
//	               cgroup v2 where the platform enforces them, with a
//	               loud IsolationReport stating what was actually
//	               applied vs unavailable (compartment_process.go)
//
// Every tier shares: a private store namespace, per-tenant budgets
// (concurrency, egress bytes, KV bytes), manifest-only egress hosts,
// label-checked logging, and security events on denial. Nothing here
// runs on the lean path: a compartment exists only where the app
// explicitly creates one.

// Tier is a compartment isolation tier.
type Tier uint8

const (
	// TierCaps is T0: capabilities + labels, in-process, trusted code.
	TierCaps Tier = iota
	// TierWASM is T1: WASM guest, host imports are caps.
	TierWASM
	// TierProcess is T2: worker process with OS isolation.
	TierProcess
)

func (t Tier) String() string {
	switch t {
	case TierCaps:
		return "T0-caps"
	case TierWASM:
		return "T1-wasm"
	case TierProcess:
		return "T2-process"
	}
	return fmt.Sprintf("tier-%d", uint8(t))
}

// EgressFetcher performs one egress request that the compartment has
// already authorised (manifest host + budget). It is defined locally so
// compartments do not couple to the egress-policy plane: the integrator
// wires the real policy fetcher (resolve → validate → pin → dial) here.
// A nil fetcher means NO egress: Fetch fails closed, never dials itself.
type EgressFetcher func(ctx context.Context, req FetchReq) (FetchResp, error)

// ErrCompartmentDenied is returned (wrapped) when a compartment refuses
// an operation: ungranted host, ungranted import, label violation, no
// fetcher configured, bad key, etc.
var ErrCompartmentDenied = errors.New("vayu: compartment denied")

// ErrBudgetExceeded is returned (wrapped) when a per-tenant or
// per-compartment budget (concurrency, egress bytes, KV bytes) is spent.
var ErrBudgetExceeded = errors.New("vayu: compartment budget exceeded")

// CompartmentConfig configures a Compartment. Every parameter is
// settable here or via a CompartmentOption func; zero values get the
// documented defaults.
type CompartmentConfig struct {
	Tier Tier

	// Fuel is the WASM instruction budget per call (T1). Default 1e6.
	// Negative means "use default"; there is no unlimited setting.
	Fuel int64
	// MemoryBytes caps guest memory (T1) and is the cgroup memory.max
	// request (T2, when > 0). Default 16 MiB for T1.
	MemoryBytes int64
	// PoolSize is the max pooled WASM instances per tenant (T1).
	// Default 4.
	PoolSize int

	// EgressHosts is the manifest of hosts this compartment may fetch.
	// Entries: "api.example.com", "api.example.com:443",
	// "*.example.com", optionally scheme-prefixed ("http://…") to
	// allow plaintext; without a scheme only https is allowed. Empty
	// means no egress at all.
	EgressHosts []string
	// Fetcher performs authorised egress. Nil = egress denied even if
	// EgressHosts is non-empty (fail closed, no ambient dialing).
	Fetcher EgressFetcher

	// TenantIsolation keys store namespace, WASM instance pool and
	// budgets by tenant. When false every caller shares one tenant
	// slot ("") — only sensible for single-tenant compartments.
	TenantIsolation bool

	// MaxConcurrency caps simultaneous executions per tenant
	// (0 = default 16, negative = unlimited).
	MaxConcurrency int
	// MaxTotalConcurrency caps simultaneous executions across tenants
	// (0 = default 256, negative = unlimited).
	MaxTotalConcurrency int
	// MaxEgressBytes is the per-tenant egress budget (request +
	// response bytes) per BudgetWindow. 0 = default 16 MiB,
	// negative = unlimited.
	MaxEgressBytes int64
	// BudgetWindow is the egress budget reset interval. Default 1m.
	BudgetWindow time.Duration
	// MaxKVBytes caps total stored bytes per tenant namespace.
	// 0 = default 16 MiB, negative = unlimited.
	MaxKVBytes int64
	// MaxKVValueBytes caps one KV value. Default 1 MiB.
	MaxKVValueBytes int64

	// CallTimeout bounds one WASM/worker call (0 = default 30s,
	// negative = no timeout beyond ctx).
	CallTimeout time.Duration
	// ClockGranularity coarsens the guest/worker clock. Default 1s;
	// finer values are clamped to 1s (guests never get a precise clock).
	ClockGranularity time.Duration
	// LogClearance is the highest LabelClass the compartment may log.
	// Zero value = LabelPublic (only public data loggable); raise
	// explicitly for Internal. Confidential/Restricted are denied
	// unless clearance is raised to them.
	LogClearance LabelClass
	// LogFunc receives label-cleared log lines. Nil = lines go to Sink
	// as compartment.log events only.
	LogFunc func(tenant string, class LabelClass, msg string)
	// Sink receives security events (denials, budget exhaustion,
	// worker start/stop). Nil = events dropped (caller opted out).
	Sink SecurityEventSink
	// Store is the backing store; keys are namespaced per compartment
	// and tenant before reaching it, so compartments may safely share
	// one backing store. Nil = private in-memory store.
	Store Store

	// --- T2 process options (compartment_process.go) ---

	// WorkerCommand is the worker argv. Empty = re-exec os.Executable
	// with the worker env guard; the app's main must call
	// MaybeRunCompartmentWorker(handler) before serving.
	WorkerCommand []string
	// WorkerEnv adds environment variables for the worker. The worker
	// otherwise starts with a scrubbed environment (PATH only, plus
	// the guard) — credentials in the parent env do not leak in.
	WorkerEnv []string
	// LandlockPaths are the only filesystem paths the worker may touch
	// (Linux). Empty = no filesystem access at all.
	LandlockPaths []LandlockPath
	// Seccomp installs the worker syscall allowlist (Linux).
	// Default true; set DisableSeccomp to opt out explicitly.
	DisableSeccomp bool
	// Namespaces requested for the worker (Linux). Zero value gets
	// defaults: net+mount+pid on, user off (user is auto-enabled when
	// unprivileged namespace creation needs it). Set
	// NamespacesSet=true to take the struct literally.
	Namespaces    NamespaceConfig
	NamespacesSet bool
	// EgressProxy requires a private network namespace with no egress
	// interfaces: the worker can only fetch via host callbacks under
	// cap. Worker start FAILS if the netns cannot be created.
	EgressProxy bool
	// AllowDegradedIsolation permits starting a worker when a
	// requested isolation mechanism is unavailable. Default false:
	// unavailable isolation is a start error, loudly reported —
	// never silently claimed. (EgressProxy netns is never degradable.)
	AllowDegradedIsolation bool
	// CPUMaxPercent is the cgroup v2 cpu.max request (100 = one core).
	CPUMaxPercent int
	// WorkerUID/WorkerGID drop the worker to this uid/gid (0 = keep).
	WorkerUID int
	WorkerGID int
	// RestartWorker restarts a dead/timed-out worker on next call.
	RestartWorker bool
}

// LandlockPath grants a worker filesystem access to one path subtree.
type LandlockPath struct {
	Path     string
	Writable bool // false = read-only (read file + read dir + execute)
}

// NamespaceConfig selects Linux namespaces for a T2 worker.
type NamespaceConfig struct {
	Net   bool // private network namespace (no egress interfaces)
	Mount bool // private mount namespace (mounts made private)
	PID   bool // private PID namespace (worker is pid 1 inside)
	User  bool // private user namespace (uid mapped to root inside)
	IPC   bool
	UTS   bool
}

// CompartmentOption configures a Compartment (config-func form).
type CompartmentOption func(*CompartmentConfig)

// CompartmentTier selects the isolation tier.
func CompartmentTier(t Tier) CompartmentOption {
	return func(c *CompartmentConfig) { c.Tier = t }
}

// CompartmentFuel sets the WASM instruction budget per call.
func CompartmentFuel(n int64) CompartmentOption {
	return func(c *CompartmentConfig) { c.Fuel = n }
}

// CompartmentMemory sets the memory cap (guest memory / cgroup request).
func CompartmentMemory(n int64) CompartmentOption {
	return func(c *CompartmentConfig) { c.MemoryBytes = n }
}

// CompartmentEgress adds manifest egress hosts.
func CompartmentEgress(hosts ...string) CompartmentOption {
	return func(c *CompartmentConfig) { c.EgressHosts = append(c.EgressHosts, hosts...) }
}

// CompartmentTenantIsolation toggles per-tenant isolation.
func CompartmentTenantIsolation(on bool) CompartmentOption {
	return func(c *CompartmentConfig) { c.TenantIsolation = on }
}

// CompartmentFetcher wires the authorised-egress performer.
func CompartmentFetcher(f EgressFetcher) CompartmentOption {
	return func(c *CompartmentConfig) { c.Fetcher = f }
}

// CompartmentBudgets sets per-tenant concurrency and egress-byte budgets.
func CompartmentBudgets(maxConcurrency int, maxEgressBytes int64) CompartmentOption {
	return func(c *CompartmentConfig) {
		c.MaxConcurrency = maxConcurrency
		c.MaxEgressBytes = maxEgressBytes
	}
}

// CompartmentSink wires the security-event sink.
func CompartmentSink(s SecurityEventSink) CompartmentOption {
	return func(c *CompartmentConfig) { c.Sink = s }
}

// CompartmentStore sets the backing store (namespaced before use).
func CompartmentStore(s Store) CompartmentOption {
	return func(c *CompartmentConfig) { c.Store = s }
}

func (c *CompartmentConfig) defaults() {
	if c.Fuel <= 0 {
		c.Fuel = 1_000_000
	}
	if c.MemoryBytes <= 0 && c.Tier == TierWASM {
		c.MemoryBytes = 16 << 20
	}
	if c.PoolSize <= 0 {
		c.PoolSize = 4
	}
	if c.MaxConcurrency == 0 {
		c.MaxConcurrency = 16
	}
	if c.MaxTotalConcurrency == 0 {
		c.MaxTotalConcurrency = 256
	}
	if c.MaxEgressBytes == 0 {
		c.MaxEgressBytes = 16 << 20
	}
	if c.BudgetWindow <= 0 {
		c.BudgetWindow = time.Minute
	}
	if c.MaxKVBytes == 0 {
		c.MaxKVBytes = 16 << 20
	}
	if c.MaxKVValueBytes <= 0 {
		c.MaxKVValueBytes = 1 << 20
	}
	if c.CallTimeout == 0 {
		c.CallTimeout = 30 * time.Second
	}
	if c.ClockGranularity < time.Second {
		c.ClockGranularity = time.Second
	}
	if !c.NamespacesSet && c.Tier == TierProcess {
		c.Namespaces = NamespaceConfig{Net: true, Mount: true, PID: true}
	}
}

// tenantBudget is one tenant's budget ledger inside a compartment.
type tenantBudget struct {
	sem         chan struct{} // nil = unlimited
	egressUsed  int64
	windowStart time.Time
	kvBytes     int64
	kvSizes     map[string]int64
	calls       int64
	denied      int64
}

// Compartment is one isolation boundary. Safe for concurrent use.
type Compartment struct {
	name string
	cfg  CompartmentConfig
	app  *App

	store Store

	mu      sync.Mutex
	tenants map[string]*tenantBudget
	total   chan struct{} // compartment-wide concurrency, nil = unlimited

	wasm *wasmCompartmentState
	proc *processCompartmentState
}

// compartmentRegistry keeps per-app compartments without touching the
// App struct (integrator owns Config/Ctx wiring).
var compartmentRegistry sync.Map // *App -> *sync.Map(name -> *Compartment)

// Compartment returns (creating on first use) the named compartment.
// Creating the same name twice panics: two definitions of one boundary
// is a programming error, and silent reuse would hide it.
func (a *App) Compartment(name string, opts ...CompartmentOption) *Compartment {
	return a.compartmentWithConfig(name, CompartmentConfig{}, opts...)
}

// CompartmentWithConfig is the config-struct form of Compartment.
func (a *App) CompartmentWithConfig(name string, cfg CompartmentConfig, opts ...CompartmentOption) *Compartment {
	return a.compartmentWithConfig(name, cfg, opts...)
}

func (a *App) compartmentWithConfig(name string, cfg CompartmentConfig, opts ...CompartmentOption) *Compartment {
	regAny, _ := compartmentRegistry.LoadOrStore(a, &sync.Map{})
	reg := regAny.(*sync.Map)
	c := newCompartment(name, cfg, opts...)
	c.app = a
	if _, loaded := reg.LoadOrStore(name, c); loaded {
		panic(fmt.Sprintf("vayu: compartment %q already defined on this app", name))
	}
	return c
}

// Compartments lists the app's compartments (sorted by name).
func (a *App) Compartments() []*Compartment {
	regAny, ok := compartmentRegistry.Load(a)
	if !ok {
		return nil
	}
	var out []*Compartment
	regAny.(*sync.Map).Range(func(_, v any) bool {
		out = append(out, v.(*Compartment))
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// NewCompartment creates a standalone compartment (no App).
func NewCompartment(name string, cfg CompartmentConfig, opts ...CompartmentOption) *Compartment {
	return newCompartment(name, cfg, opts...)
}

func newCompartment(name string, cfg CompartmentConfig, opts ...CompartmentOption) *Compartment {
	if name == "" || strings.ContainsAny(name, "\x00/") {
		panic("vayu: compartment name must be non-empty and contain no NUL or '/'")
	}
	for _, o := range opts {
		o(&cfg)
	}
	cfg.defaults()
	c := &Compartment{name: name, cfg: cfg, tenants: map[string]*tenantBudget{}}
	c.store = cfg.Store
	if c.store == nil {
		c.store = NewMemoryStore()
	}
	if cfg.MaxTotalConcurrency > 0 {
		c.total = make(chan struct{}, cfg.MaxTotalConcurrency)
	}
	return c
}

// Name returns the compartment name.
func (c *Compartment) Name() string { return c.name }

// Tier returns the compartment tier.
func (c *Compartment) Tier() Tier { return c.cfg.Tier }

// Config returns a copy of the effective configuration.
func (c *Compartment) Config() CompartmentConfig { return c.cfg }

func (c *Compartment) tenantKey(tenant string) string {
	if !c.cfg.TenantIsolation {
		return ""
	}
	return tenant
}

func (c *Compartment) budget(tenant string) *tenantBudget {
	tenant = c.tenantKey(tenant)
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.tenants[tenant]
	if !ok {
		b = &tenantBudget{windowStart: time.Now(), kvSizes: map[string]int64{}}
		if c.cfg.MaxConcurrency > 0 {
			b.sem = make(chan struct{}, c.cfg.MaxConcurrency)
		}
		c.tenants[tenant] = b
	}
	return b
}

func (c *Compartment) emit(kind, tenant, subject string, detail map[string]string) {
	if c.cfg.Sink == nil {
		return
	}
	_ = c.cfg.Sink.AppendSecurityEvent(SecurityEvent{
		Time: time.Now(), Kind: kind, Actor: "compartment:" + c.name,
		Tenant: tenant, Subject: subject, Detail: detail,
	})
}

func (c *Compartment) deny(tenant, what, why string) error {
	b := c.budget(tenant)
	c.mu.Lock()
	b.denied++
	c.mu.Unlock()
	c.emit("compartment.deny", tenant, what, map[string]string{"reason": why, "tier": c.cfg.Tier.String()})
	return fmt.Errorf("%w: %s: %s", ErrCompartmentDenied, what, why)
}

// Acquire takes one concurrency slot for the tenant (and the
// compartment). It blocks until a slot frees or ctx ends. The returned
// release func must be called exactly once.
func (c *Compartment) Acquire(ctx context.Context, tenant string) (func(), error) {
	b := c.budget(tenant)
	if c.total != nil {
		select {
		case c.total <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if b.sem != nil {
		select {
		case b.sem <- struct{}{}:
		case <-ctx.Done():
			if c.total != nil {
				<-c.total
			}
			return nil, ctx.Err()
		}
	}
	c.mu.Lock()
	b.calls++
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			if b.sem != nil {
				<-b.sem
			}
			if c.total != nil {
				<-c.total
			}
		})
	}, nil
}

// TryAcquire is Acquire without blocking: a full budget is an
// immediate ErrBudgetExceeded (noisy-tenant load shedding).
func (c *Compartment) TryAcquire(tenant string) (func(), error) {
	b := c.budget(tenant)
	if c.total != nil {
		select {
		case c.total <- struct{}{}:
		default:
			c.emit("compartment.budget", tenant, "concurrency-total", nil)
			return nil, fmt.Errorf("%w: compartment concurrency", ErrBudgetExceeded)
		}
	}
	if b.sem != nil {
		select {
		case b.sem <- struct{}{}:
		default:
			if c.total != nil {
				<-c.total
			}
			c.emit("compartment.budget", tenant, "concurrency", nil)
			return nil, fmt.Errorf("%w: tenant %q concurrency", ErrBudgetExceeded, tenant)
		}
	}
	c.mu.Lock()
	b.calls++
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			if b.sem != nil {
				<-b.sem
			}
			if c.total != nil {
				<-c.total
			}
		})
	}, nil
}

// Run executes fn inside the compartment's budgets (the T0 execution
// helper; T1/T2 have CallWasm / CallWorker). fn receives no ambient
// authority from the compartment: it should use c.Fetch / c.KV* /
// c.Log, which are the capability surface.
func (c *Compartment) Run(ctx context.Context, tenant string, fn func(ctx context.Context) error) error {
	release, err := c.Acquire(ctx, tenant)
	if err != nil {
		return err
	}
	defer release()
	if c.cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.CallTimeout)
		defer cancel()
	}
	return fn(ctx)
}

// chargeEgress debits the tenant's egress budget.
func (c *Compartment) chargeEgress(tenant string, n int64) error {
	if c.cfg.MaxEgressBytes < 0 || n <= 0 {
		return nil
	}
	b := c.budget(tenant)
	c.mu.Lock()
	now := time.Now()
	if now.Sub(b.windowStart) >= c.cfg.BudgetWindow {
		b.windowStart = now
		b.egressUsed = 0
	}
	if b.egressUsed+n > c.cfg.MaxEgressBytes {
		b.denied++
		used := b.egressUsed
		c.mu.Unlock()
		c.emit("compartment.budget", tenant, "egress-bytes",
			map[string]string{"used": fmt.Sprint(used), "want": fmt.Sprint(n)})
		return fmt.Errorf("%w: tenant %q egress bytes", ErrBudgetExceeded, tenant)
	}
	b.egressUsed += n
	c.mu.Unlock()
	return nil
}

// egressHostAllowed checks a URL against the manifest egress hosts.
// Default-deny: no entry, no fetch. Scheme must be https unless the
// manifest entry explicitly carries http://.
func (c *Compartment) egressHostAllowed(rawURL string) (host string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", false
	}
	if u.User != nil {
		return u.Host, false // credentials in URL are never a cap
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return u.Host, false
	}
	urlHost := strings.ToLower(u.Hostname())
	urlPort := u.Port()
	if urlPort == "" {
		if scheme == "https" {
			urlPort = "443"
		} else {
			urlPort = "80"
		}
	}
	for _, entry := range c.cfg.EgressHosts {
		e := strings.ToLower(strings.TrimSpace(entry))
		entryScheme := "https"
		if strings.HasPrefix(e, "https://") {
			e = strings.TrimPrefix(e, "https://")
		} else if strings.HasPrefix(e, "http://") {
			entryScheme = "http"
			e = strings.TrimPrefix(e, "http://")
		}
		if scheme != entryScheme {
			continue
		}
		e = strings.TrimSuffix(e, "/")
		entryHost, entryPort := e, ""
		if h, p, err := net.SplitHostPort(e); err == nil {
			entryHost, entryPort = h, p
		}
		if entryPort != "" && entryPort != urlPort {
			continue
		}
		if entryPort == "" {
			// No port in manifest = default port for the scheme only,
			// so "api.example.com" cannot be used to reach :8443.
			def := "443"
			if scheme == "http" {
				def = "80"
			}
			if urlPort != def {
				continue
			}
		}
		if strings.HasPrefix(entryHost, "*.") {
			suffix := entryHost[1:] // ".example.com"
			if strings.HasSuffix(urlHost, suffix) && urlHost != entryHost[2:] {
				return u.Host, true
			}
			continue
		}
		if entryHost == urlHost {
			return u.Host, true
		}
	}
	return u.Host, false
}

// Fetch performs egress under the compartment's manifest + budget.
// This is the ONLY egress path a compartment offers: ungranted host,
// missing fetcher, or spent budget all fail closed.
func (c *Compartment) Fetch(ctx context.Context, tenant string, req FetchReq) (FetchResp, error) {
	host, ok := c.egressHostAllowed(req.URL)
	if !ok {
		return FetchResp{}, c.deny(tenant, "fetch", "host "+host+" not in compartment manifest")
	}
	if c.cfg.Fetcher == nil {
		return FetchResp{}, c.deny(tenant, "fetch", "no egress fetcher configured (fail closed)")
	}
	if err := c.chargeEgress(tenant, int64(len(req.Body))+int64(len(req.URL))); err != nil {
		return FetchResp{}, err
	}
	resp, err := c.cfg.Fetcher(ctx, req)
	if err != nil {
		return FetchResp{}, err
	}
	if err := c.chargeEgress(tenant, int64(len(resp.Body))); err != nil {
		// Response arrived but is over budget: drop it, do not hand
		// the tenant bytes it did not pay for.
		return FetchResp{}, err
	}
	return resp, nil
}

// --- Namespaced KV: the compartment's private store namespace ---

func (c *Compartment) kvKey(tenant, key string) (string, error) {
	if key == "" || len(key) > 512 || strings.ContainsRune(key, '\x00') {
		return "", c.deny(tenant, "kv", "invalid key")
	}
	// NUL-separated prefix: a tenant key can never spell another
	// compartment's or tenant's namespace, whatever it contains.
	return "kavach\x00" + c.name + "\x00" + c.tenantKey(tenant) + "\x00" + key, nil
}

// KVGet reads from the tenant's compartment namespace. Naming a key
// that exists in another tenant/compartment (e.g. a credential name)
// returns not-found: the namespace is the capability.
func (c *Compartment) KVGet(tenant, key string) ([]byte, bool, error) {
	k, err := c.kvKey(tenant, key)
	if err != nil {
		return nil, false, err
	}
	v, ok := c.store.Get(k)
	return v, ok, nil
}

// KVPut writes to the tenant's compartment namespace under KV budgets.
func (c *Compartment) KVPut(tenant, key string, value []byte) error {
	k, err := c.kvKey(tenant, key)
	if err != nil {
		return err
	}
	if int64(len(value)) > c.cfg.MaxKVValueBytes {
		return c.deny(tenant, "kv", "value exceeds MaxKVValueBytes")
	}
	b := c.budget(tenant)
	c.mu.Lock()
	oldSize := b.kvSizes[key]
	delta := int64(len(value)) - oldSize
	if c.cfg.MaxKVBytes >= 0 && b.kvBytes+delta > c.cfg.MaxKVBytes {
		c.mu.Unlock()
		c.emit("compartment.budget", tenant, "kv-bytes", nil)
		return fmt.Errorf("%w: tenant %q kv bytes", ErrBudgetExceeded, tenant)
	}
	b.kvSizes[key] = int64(len(value))
	b.kvBytes += delta
	c.mu.Unlock()
	if err := c.store.Set(k, append([]byte{}, value...), 0); err != nil {
		c.mu.Lock()
		b.kvSizes[key] = oldSize
		b.kvBytes -= delta
		c.mu.Unlock()
		return err
	}
	return nil
}

// KVDelete removes a key from the tenant's compartment namespace.
func (c *Compartment) KVDelete(tenant, key string) error {
	k, err := c.kvKey(tenant, key)
	if err != nil {
		return err
	}
	b := c.budget(tenant)
	c.mu.Lock()
	b.kvBytes -= b.kvSizes[key]
	delete(b.kvSizes, key)
	c.mu.Unlock()
	return c.store.Delete(k)
}

// Log emits a label-checked log line. Data classified above the
// compartment's LogClearance is refused (Restricted is unloggable
// unless clearance is explicitly raised) and the refusal is an event.
func (c *Compartment) Log(tenant string, class LabelClass, msg string) error {
	if class > c.cfg.LogClearance {
		return c.deny(tenant, "log", "label "+class.String()+" above clearance "+c.cfg.LogClearance.String())
	}
	if len(msg) > 8192 {
		msg = msg[:8192]
	}
	if c.cfg.LogFunc != nil {
		c.cfg.LogFunc(tenant, class, msg)
	}
	c.emit("compartment.log", tenant, class.String(), map[string]string{"msg": msg})
	return nil
}

// Now returns the coarsened clock guests/workers are allowed to see.
func (c *Compartment) Now() time.Time {
	return time.Now().Truncate(c.cfg.ClockGranularity)
}

// CompartmentStats is one tenant's budget usage snapshot.
type CompartmentStats struct {
	Tenant     string
	Calls      int64
	Denied     int64
	EgressUsed int64
	KVBytes    int64
	InFlight   int
}

// Stats returns the tenant's budget usage.
func (c *Compartment) Stats(tenant string) CompartmentStats {
	b := c.budget(tenant)
	c.mu.Lock()
	defer c.mu.Unlock()
	st := CompartmentStats{Tenant: tenant, Calls: b.calls, Denied: b.denied,
		EgressUsed: b.egressUsed, KVBytes: b.kvBytes}
	if b.sem != nil {
		st.InFlight = len(b.sem)
	}
	return st
}

// IsolationEntry is one isolation mechanism's honest status.
type IsolationEntry struct {
	Mechanism string // e.g. "landlock", "seccomp", "netns", "cgroup-memory"
	Status    string // "enforced", "unavailable", "not-requested", "audit-only", "failed"
	Detail    string
}

// IsolationReport states what isolation was ACTUALLY enforced vs
// unavailable/not-requested. Kavach never claims a tier the platform
// did not enforce; this report is the evidence.
type IsolationReport struct {
	Subject string // compartment name, "self-sandbox", ...
	Tier    string
	Entries []IsolationEntry
}

func (r IsolationReport) String() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "isolation report: %s (%s)\n", r.Subject, r.Tier)
	for _, e := range r.Entries {
		fmt.Fprintf(&sb, "  %-22s %-14s %s\n", e.Mechanism, e.Status, e.Detail)
	}
	return sb.String()
}

// Enforced reports whether the named mechanism is enforced.
func (r IsolationReport) Enforced(mechanism string) bool {
	for _, e := range r.Entries {
		if e.Mechanism == mechanism {
			return e.Status == "enforced"
		}
	}
	return false
}

// IsolationReport describes this compartment's isolation. For T2 it
// reflects the running worker if started, else what would be requested.
func (c *Compartment) IsolationReport() IsolationReport {
	switch c.cfg.Tier {
	case TierWASM:
		return IsolationReport{Subject: c.name, Tier: c.cfg.Tier.String(), Entries: []IsolationEntry{
			{"wasm-interpreter", "enforced", "zero-dep interpreter; imports limited to kavach host-cap ABI"},
			{"fuel", "enforced", fmt.Sprintf("%d instructions/call", c.cfg.Fuel)},
			{"guest-memory", "enforced", fmt.Sprintf("cap %d bytes; per-tenant instances; memory zeroed+reinitialised on pool return", c.cfg.MemoryBytes)},
			{"egress-manifest", "enforced", fmt.Sprintf("hosts %v", c.cfg.EgressHosts)},
			{"store-namespace", "enforced", "per-compartment/per-tenant KV namespace"},
		}}
	case TierProcess:
		if c.proc != nil {
			c.proc.mu.Lock()
			w := c.proc.worker
			c.proc.mu.Unlock()
			if w != nil {
				return w.IsolationReport()
			}
		}
		return platformProcessReport(c, nil)
	default:
		return IsolationReport{Subject: c.name, Tier: c.cfg.Tier.String(), Entries: []IsolationEntry{
			{"caps+labels", "enforced", "in-process; trusted code only — Go cannot sandbox in-process code"},
			{"egress-manifest", "enforced", fmt.Sprintf("hosts %v", c.cfg.EgressHosts)},
			{"store-namespace", "enforced", "per-compartment/per-tenant KV namespace"},
			{"budgets", "enforced", "per-tenant concurrency/egress/KV budgets"},
		}}
	}
}
