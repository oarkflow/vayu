// Package vayu is a zero-dependency, multi-protocol HTTP server framework
// for Go: Fiber-like API, compiled router, workflow/DAG pipelines, page
// rendering, WebSocket, SSE, raw TCP/UDP. Standard library only.
package vayu

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/oarkflow/vayu/json"
)

// Protocols is a bitmask of enabled protocols.
type Protocols uint32

const (
	HTTP1 Protocols = 1 << iota
	HTTP2
	HTTP3 // QUIC/UDP: StartHTTP3TLS/ListenHTTP3, in addition to Listen for TCP
	WebSocketProto
	SSEProto
	RawTCP
	RawUDP
	GRPCProto
	MQTTProto
	CoAPProto
	DoHProto
	WebTransportProto
)

// Version is the Vayu release version (single source of truth:
// SBOM, MCP manifest, CLI and banner all read it).
const Version = "7.3.6"

// Config configures an App. Zero values get production defaults.
type Config struct {
	AppName              string
	DisablePanicRecovery bool      // opt-out: handler panics propagate (default recover -> 500)
	Protocols            Protocols // default HTTP1|HTTP2|WebSocketProto|SSEProto
	MaxHeaderBytes       int       // default 64 KiB
	MaxBodyBytes         int64     // default 10 MiB
	ReadTimeout          time.Duration
	// MinBodyRate is the minimum average request-body throughput in bytes/s
	// (0 = 1024, negative = off). Each 32 KiB of body must arrive within 5s plus
	// its share at this rate, so a slow-POST trickle is cut off while slow but
	// steady uploads are not.
	MinBodyRate                 int           // 0 = off (1024 under Hardened)
	WebSocketCheckOrigin        bool          // reject cross-origin WebSocket upgrades (implied by Hardened or a non-empty WebSocketAllowedOrigins)
	ReadHeaderTimeout           time.Duration // max time to receive a full request head once its first byte arrives (0 = off, 10s under Hardened)
	WriteTimeout                time.Duration
	IdleTimeout                 time.Duration
	ShutdownGrace               time.Duration
	UpgradeTimeout              time.Duration // how long Upgrade waits for the new process to become ready (default 30s)
	ServerHeader                string        // default "Vayu"; set "-" to omit
	AltSvc                      string        // optional Alt-Svc header value
	QUICMaxConns                int           // max concurrent QUIC connections (0 = unlimited, 10000 under Hardened); Retry turns on automatically at half
	QUICMaxInflight             int           // max concurrent QUIC datagram handlers (0 = unbounded, 4096 under Hardened)
	QUICRetry                   bool          // require Retry address validation for HTTP/3
	QUICMaxEarlyData            int           // >0 enables 0-RTT session tickets
	QPACKCapacity               int           // QPACK dynamic table capacity (0 = static only)
	MaxConns                    int           // max concurrent TCP connections (0 = unlimited, 100000 under Hardened)
	ListenBacklog               int           // TCP listen backlog (0 = 1024, negative = OS default via net.Listen; kernel may cap, e.g. darwin somaxconn)
	Acceptors                   int           // accept-loop goroutines per listener (0 = 1, max 64)
	MaxConnsPerIP               int           // max concurrent connections per source IP (0 = unlimited; set behind no proxy)
	MaxInFlight                 int64         // max concurrent in-flight requests (0 = unlimited)
	InFlightShards              int           // in-flight counter shards (0 = 32, rounded up to a power of two, max 256; 1 = single counter)
	MaxGoroutines               int           // max goroutines before 503 load shedding (0 = unlimited)
	MaxHeapBytes                uint64        // max HeapAlloc bytes before 503 load shedding (0 = unlimited)
	ResourceCheckInterval       time.Duration // sampling window for goroutines/heap (default 250ms)
	HTTP2MaxConcurrentStreams   int           // max concurrent HTTP/2 streams per connection (default 250)
	HTTP2MaxControlFramesPerSec int           // PING/SETTINGS/PRIORITY/empty-DATA frames per second before GOAWAY (default 1000; <0 disables)
	HTTP2MaxResetsPerSec        int           // client RST_STREAM frames per second before GOAWAY, the Rapid Reset guard (default 200; <0 disables)
	StreamRequestBody           bool          // dispatch after headers; handler streams via BodyReader()
	OCSPStaple                  []byte        // DER OCSP response stapled to TLS cert
	ECHKeys                     []byte        // ECH config list
	ECHPrivateKey               []byte        // ECH private key (DER)
	Cells                       int           // SO_REUSEPORT acceptors: 0/1 single, >1 n, -1 GOMAXPROCS
	Transport                   string        // extensible transport name (RegisterTransport); empty = platform default
	Reactor                     string        // "" = epoll on Linux (fast default); "goroutine" opt-out; "io_uring"
	ReactorInline               bool          // run handlers on reactor goroutine (fast, handlers must not block)
	CaseSensitive               bool          // routing case sensitivity (default true paths, methods always)
	StrictRouting               bool          // trailing slash strict (default: /a == /a/)
	ErrorHandler                func(c Ctx, err error) error
	DisableDate                 bool
	Banner                      string // custom startup banner (empty = default)
	DisableStartupMessage       bool   // silence banner on Listen
	DisableSignals              bool   // don't trap SIGINT/SIGTERM in Listen
	// Hardened turns on the whole defensive profile in one switch: default-deny
	// auth (see hardenerFn) plus the network limits below at their recommended
	// values (ReadHeaderTimeout 10s, MaxConns 100000, MinBodyRate 1 KiB/s,
	// HTTP/2 flood budgets, QUICMaxConns/QUICMaxInflight, WebSocket origin
	// check). Without it every one of those is OFF and the server runs the
	// leanest path. Individual fields always win: set a positive value to
	// enable one limit alone, or a negative value to switch it off under
	// Hardened.
	Hardened   bool
	AuthSecret string // secret for hardened sessions/JWT; must be >= 32 bytes under Hardened
	// HardenedNoAuth is the explicit, named opt-out from default-deny
	// authentication under Hardened (network limits stay on). Without
	// it, Hardened with a missing/short AuthSecret refuses to start.
	// Setting it logs a loud warning at startup and in SecurityReport.
	HardenedNoAuth bool
	// AllowPlainHTTP acknowledges serving plain HTTP under Hardened
	// (e.g. TLS terminated by a trusted local proxy). Without it,
	// Listen/Start (plain) refuse to start under Hardened; TLS and
	// Unix-socket entry points are unaffected.
	AllowPlainHTTP bool
	// AllowUnknownConfigKeys opts out of strict config decoding:
	// unknown VAYU_* keys in the .env file are then ignored instead
	// of failing startup (misspellings included). JSON file config
	// has its own allowUnknownKeys field / LoadFileConfigOpts.
	AllowUnknownConfigKeys bool
	// InsecureCookies opts out of forcing the Secure flag on cookies
	// under Hardened (TLS requests still get Secure unless the
	// individual CookieOptions.Insecure is set). Local plain-HTTP
	// development only.
	InsecureCookies  bool
	EnvFile          string         // .env path loaded at startup (e.g. ".env")
	EnvReload        bool           // reload entire app when .env changes
	Defaults         Map            // config tree defaults (dot notation, FromEnv leaves)
	Authorizer       Authorizer     // interchangeable RBAC/ABAC/ReBAC authorizer
	RuleEngine       RuleEngine     // interchangeable rule/policy engine (default BuiltinRuleEngine)
	Broker           Broker         // interchangeable background broker (default BuiltinBroker)
	TCPGuard         TCPGuard       // interchangeable security/business-rule guard (default BuiltinTCPGuard)
	TemplateEngine   TemplateEngine // interchangeable template engine (e.g. SPL)
	DisableHTTP1     bool           // disable HTTP/1.1
	DisableHTTP2     bool           // disable HTTP/2
	DisableWebSocket bool           // disable WebSocket upgrades
	// WebSocketAllowedOrigins lists browser Origins (scheme://host[:port])
	// allowed to open WebSockets in addition to same-origin. "*" allows any
	// origin (disables the CSWSH check). Requests without an Origin header
	// (non-browser clients) are always allowed.
	WebSocketAllowedOrigins  []string
	WebSocketMaxMessageBytes int64 // max inbound WebSocket message/frame (default 16 MiB)
	DisableSSE               bool  // disable Server-Sent Events
	EnableHTTP3              bool  // enable HTTP/3 (QUIC)
	// fh-parity configuration (zero values preserve prior behaviour,
	// except SecureByDefault which is opt-in).
	HandlerTimeout          time.Duration     // max handler execution (0=off; handler runs in goroutine, 504 on expiry)
	TLSHandshakeTimeout     time.Duration     // max TLS handshake (0=ReadHeader/ReadTimeout fallback)
	MaxHeaderCount          int               // max header fields (0=off)
	MaxRequestLineSize      int               // max request-line bytes (0=MaxHeaderBytes)
	DisableH2C              bool              // disable h2c prior-knowledge
	DisableKeepAlive        bool              // close connection after each response
	NotFoundHandler         Handler           // custom 404 (runs inside global middleware)
	MethodNotAllowedHandler Handler           // custom 405 (Allow header set first)
	AllowedHosts            []string          // host allowlist, "*.example.com" wildcard (empty=all)
	SecureByDefault         bool              // default security headers on every response
	RequestHeadHandler      func(c Ctx) error // called after headers, before body read (H1); error rejects
	// Kavach (v7.3.0) opt-in security surfaces. Nil = feature off, lean path.
	Caps    *CapConfig        // capability issuer/Require defaults
	Keyring Keyring           // seal key hierarchy root (KMS/HSM/local-dev)
	Ledger  SecurityEventSink // transparency/audit sink for security events
	Egress  *EgressPolicy     // outbound policy for c.Fetch (nil = deny-private)
	// RouteCache configures the param-route template cache (v7.3.2).
	// Nil = enabled at default capacity 1024 templates. Set
	// &RouteCacheConfig{Enabled: vayu.Bool(false)} to disable, or
	// Capacity to bound it (negative disables, >65536 clamped).
	RouteCache *RouteCacheConfig
	// RouteMemo toggles the ctx-local last-route memo (v7.3.2):
	// repeated same-route requests on a pooled ctx skip routing.
	// Nil = enabled. Set vayu.Bool(false) to disable; runtime
	// toggle via App.SetRouteMemoEnabled.
	RouteMemo *bool
}

// Bool returns a pointer to b, for *bool config fields such as
// RouteCacheConfig.Enabled.
func Bool(b bool) *bool { return &b }

func (cfg *Config) defaults() {
	if cfg.Protocols == 0 {
		cfg.Protocols = HTTP1 | HTTP2 | WebSocketProto | SSEProto
	}
	if cfg.DisableHTTP1 {
		cfg.Protocols &^= HTTP1
	}
	if cfg.DisableHTTP2 {
		cfg.Protocols &^= HTTP2
	}
	if cfg.DisableWebSocket {
		cfg.Protocols &^= WebSocketProto
	}
	if cfg.DisableSSE {
		cfg.Protocols &^= SSEProto
	}
	if cfg.EnableHTTP3 {
		cfg.Protocols |= HTTP3
	}
	if cfg.MaxHeaderBytes <= 0 {
		cfg.MaxHeaderBytes = 64 << 10
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 10 << 20
	}
	if cfg.Hardened {
		cfg.applyHardenedDefaults()
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 30 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 30 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = 15 * time.Second
	}
	if cfg.ServerHeader == "" {
		cfg.ServerHeader = "Vayu"
	}
	// Fast by default, no profiles: Linux epoll reactor, inline
	// handlers, reuseport cells. Opt out with Reactor: "goroutine".
	if cfg.Reactor == "" && runtime.GOOS == "linux" {
		cfg.Reactor = "epoll"
		cfg.ReactorInline = true
	}
}

// Handler is the universal handler/node signature (Fiber-style).
// Ctx is an interface; the concrete implementation is pooled internally.
type Handler func(c Ctx) error

// Middleware wraps a Handler (onion model).
type Middleware func(next Handler) Handler

// Map is a convenience JSON object type.
type Map map[string]any

// HTTPError carries a status code through the error handler.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("%d %s", e.Status, e.Message) }

// Err creates an HTTPError.
func Err(status int, msg string) error { return &HTTPError{Status: status, Message: msg} }

// App is the server application.
type App struct {
	upgradeLn          net.Listener // raw primary TCP listener, handed to a new process by Upgrade
	cfg                Config
	router             *router
	middleware         []Middleware
	middlewareNames    []string
	started            bool
	mqttRoutes         []mqttRoute
	mqttBroker         *MQTTBroker
	methods            *methodRegistry
	templates          *pageEngine
	flows              map[string]*Flow
	plugins            map[string]Plugin
	extensionMu        sync.Mutex
	activeExtensionIDs []uint64
	extensionsStarted  bool
	hooks              Hooks
	cleanups           []cleanupEntry
	preHandlers        []hookEntry
	postHandlers       []hookEntry
	phaseSeq           int
	sessionStore       SessionStore
	container          *Container
	logger             *SimpleLogger
	healthChecks       map[string]HealthCheck
	jobsQueue          *jobQueue
	cache              Cache
	storage            Storage
	pubsub             PubSub
	mailer             Mailer
	errorHandlers      []ErrorHandlerFunc
	errorOpts          ErrorOptions
	hasErrorOpts       bool
	structuredLogger   *StructuredLogger
	customLogger       Logger
	authorizer         atomic.Pointer[authorizerHolder]
	ruleEngine         atomic.Pointer[ruleEngineHolder]
	broker             atomic.Pointer[brokerHolder]
	tcpGuard           atomic.Pointer[tcpGuardHolder]
	customEditorUI     Handler
	inFlightReqs       *inFlightCounter
	closingFlag        atomic.Bool // lock-free mirror of closing (hot path: isClosing)
	streamingRoutes    atomic.Bool // any route marked .Streaming() (hot-path gate)
	promotionRoutes    atomic.Bool // any route marked .Streaming()/.Blocking()
	lastResSample      atomic.Pointer[resourceSample]
	resSampleMu        sync.Mutex
	metricsReg         *Metrics
	spanTracer         *SpanTracer
	schemas            map[string]routeSchema
	llm                LLMProvider
	vectors            *VectorIndex
	rooms              map[string]*Room
	tableDB            *TableDB
	graphql            map[string]GraphQLResolver
	store              Store
	routes             []*Route
	workflows          map[string]*WorkflowDef
	wfMu               sync.RWMutex
	wfTrig             map[string]bool
	nodes              map[string]Handler
	executions         []*Execution
	execMu             sync.Mutex
	execSeq            int64

	mu              sync.Mutex
	listeners       []net.Listener
	conns           sync.WaitGroup
	active          map[net.Conn]bool
	ipConns         map[string]int
	connIP          map[net.Conn]string
	rejectedConns   int64
	closing         bool
	addr            string
	done            chan struct{}
	env             *envStore
	reloadRequested bool
	configTree      *configTree
	tcpApps         []tcpService
	udpApps         []udpService
	schedMu         sync.Mutex
	jobs            []*scheduledJob
	schedOn         bool
	events          map[string][]eventSub
	eventSeq        atomic.Uint64
	queues          map[string]chan any
	journal         *journal
	datagramHandler func(remote string, data []byte, send func([]byte) error)
	kvMu            sync.Mutex
	kvCache         map[string]any
	kvStore         *KVStore
	dbMu            sync.Mutex
	dbs             map[string]*sql.DB
	errorWorkflow   string
	metricsOnce     sync.Once
	metricsOn       atomic.Bool // set by MountMetrics/MetricsMiddleware
	metrics         *metrics
	tracer          Tracer
	creds           *credentialStore
	acme            *acmeClient
	fragMu          sync.Mutex
	fragCache       map[string]fragEntry
}

// New creates an App.
func New(cfg ...Config) *App {
	var c Config
	if len(cfg) > 0 {
		c = cfg[0]
	}
	c.defaults()
	a := &App{
		cfg:          c,
		inFlightReqs: newInFlightCounter(c.InFlightShards),
		router:       newRouter(c.StrictRouting),
		methods:      newMethodRegistry(),
		templates:    newPageEngine(),
		active:       map[net.Conn]bool{},
		done:         make(chan struct{}),
		flows:        map[string]*Flow{},
		workflows:    map[string]*WorkflowDef{},
		nodes:        map[string]Handler{},
	}
	if c.Authorizer != nil {
		a.SetAuthorizer(c.Authorizer)
	}
	if c.RuleEngine != nil {
		a.SetRuleEngine(c.RuleEngine)
	}
	if c.Broker != nil {
		a.SetBroker(c.Broker)
	}
	if c.TCPGuard != nil {
		a.SetTCPGuard(c.TCPGuard)
	}
	if c.TemplateEngine != nil {
		a.SetTemplateEngine(c.TemplateEngine)
	}
	if c.Hardened && hardenerFn != nil {
		hardenerFn(a, c.AuthSecret)
	}
	if c.Caps != nil {
		SetDefaultCapConfig(c.Caps)
	}
	if c.RouteCache != nil {
		a.router.setCacheConfig(*c.RouteCache)
	}
	if c.RouteMemo != nil {
		a.SetRouteMemoEnabled(*c.RouteMemo)
	}
	merged := mergeConfig(RegisteredConfig(), c.Defaults)
	if len(merged) > 0 {
		a.SetDefaults(merged)
	}
	return a
}

// Config returns the app config.
func (a *App) Config() Config { return a.cfg }

// SetRouteCacheConfig applies param-route cache settings at runtime
// (same semantics as Config.RouteCache); existing templates are
// invalidated. Safe to call concurrently with dispatch.
func (a *App) SetRouteCacheConfig(cfg RouteCacheConfig) *App {
	a.cfg.RouteCache = &cfg
	a.router.setCacheConfig(cfg)
	return a
}

// EnableProtocol enables one or more protocol flags on the app.
func (a *App) EnableProtocol(p Protocols) *App {
	a.cfg.Protocols |= p
	return a
}

// DisableProtocol disables one or more protocol flags on the app.
func (a *App) DisableProtocol(p Protocols) *App {
	a.cfg.Protocols &^= p
	return a
}

// ProtocolEnabled reports whether protocol p is enabled.
func (a *App) ProtocolEnabled(p Protocols) bool {
	return a.cfg.Protocols&p != 0
}

// Use adds global middleware. Call it before registering routes:
// middleware is chained into each route at registration time, so
// Use() after the first route does not apply to earlier routes.
// That is recorded, warned about in SecurityReport, and is a
// startup error under Config.Hardened.
func (a *App) Use(mw ...Middleware) *App {
	a.noteLateUse()
	a.middleware = append(a.middleware, mw...)
	return a
}

func (a *App) chain(h Handler, extra []Middleware) Handler {
	// extra (route/group) middleware wraps inside global middleware.
	for i := len(extra) - 1; i >= 0; i-- {
		h = extra[i](h)
	}
	for i := len(a.middleware) - 1; i >= 0; i-- {
		h = a.middleware[i](h)
	}
	return h
}

type resourceSample struct {
	at         time.Time
	goroutines int
	heapAlloc  uint64
}

func (a *App) checkResourceLimits() error {
	if a.cfg.MaxInFlight > 0 {
		// dispatch counts the request before this check, so the
		// limit is exceeded only above MaxInFlight (admission is
		// exact under concurrency, not check-then-add).
		if a.inFlightReqs.Load() > a.cfg.MaxInFlight {
			return Err(503, "server busy: max in-flight requests reached")
		}
	}
	if a.cfg.MaxGoroutines <= 0 && a.cfg.MaxHeapBytes == 0 {
		return nil
	}
	interval := a.cfg.ResourceCheckInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	now := time.Now()
	s := a.lastResSample.Load()
	if s == nil || now.Sub(s.at) >= interval {
		if a.resSampleMu.TryLock() {
			var next resourceSample
			next.at = time.Now()
			if a.cfg.MaxGoroutines > 0 {
				next.goroutines = runtime.NumGoroutine()
			}
			if a.cfg.MaxHeapBytes > 0 {
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				next.heapAlloc = ms.HeapAlloc
			}
			a.lastResSample.Store(&next)
			s = &next
			a.resSampleMu.Unlock()
		}
	}
	if s != nil {
		if a.cfg.MaxGoroutines > 0 && s.goroutines > a.cfg.MaxGoroutines {
			return Err(503, "server busy: goroutine limit reached")
		}
		if a.cfg.MaxHeapBytes > 0 && s.heapAlloc > a.cfg.MaxHeapBytes {
			return Err(503, "server busy: heap limit reached")
		}
	}
	return nil
}

// dispatch routes a context and runs the handler chain. It is the single
// entry point shared by HTTP/1.1, HTTP/2, and tests.
func (a *App) dispatch(c *ctx) {
	shard := a.inFlightReqs.addFor(c, 1)
	if a.cfg.MaxInFlight > 0 || a.cfg.MaxGoroutines > 0 || a.cfg.MaxHeapBytes > 0 {
		if err := a.checkResourceLimits(); err != nil {
			a.inFlightReqs.addShard(shard, -1)
			c.Set("Retry-After", "1")
			a.fail(c, err)
			return
		}
	}
	defer a.inFlightReqs.addShard(shard, -1)
	a.applySecureDefaults(c)
	if !a.hostAllowed(c.host) {
		if err := a.runGlobal(c, func(c Ctx) error { return Err(403, "host not allowed") }); err != nil {
			a.fail(c, err)
		}
		return
	}
	if len(a.hooks.OnRequest) > 0 || len(a.hooks.OnResponse) > 0 {
		start := time.Now()
		for _, fn := range a.hooks.OnRequest {
			fn(c)
		}
		defer func() {
			for _, fn := range a.hooks.OnResponse {
				fn(c, c.status, time.Since(start))
			}
		}()
	}
	route, params, allow := a.router.matchCtx(c)
	if route == nil {
		if len(allow) > 0 {
			c.Set("Allow", strings.Join(allow, ", "))
			if c.method == "OPTIONS" {
				// A CORS preflight must pass through global middleware (CORS
				// itself, rate limits, ...) or browsers never see the headers.
				if err := a.runGlobal(c, func(c Ctx) error { c.Status(204); return nil }); err != nil {
					a.fail(c, err)
				}
				return
			}
			for _, fn := range a.hooks.OnMethodNotAllowed {
				if err := fn(c, allow); err == nil {
					return
				}
			}
			h := a.cfg.MethodNotAllowedHandler
			if h == nil {
				h = func(c Ctx) error { return Err(405, "Method Not Allowed") }
			}
			if err := a.runGlobal(c, h); err != nil {
				a.fail(c, err)
			}
			return
		}
		for _, fn := range a.hooks.OnNotFound {
			if err := fn(c); err == nil {
				return
			}
		}
		h := a.cfg.NotFoundHandler
		if h == nil {
			h = func(c Ctx) error { return Err(404, "Not Found") }
		}
		if err := a.runGlobal(c, h); err != nil {
			a.fail(c, err)
		}
		return
	}
	c.params = params
	c.route = route
	c.routeName = route.Name
	for _, fn := range a.hooks.OnHeaders {
		fn(c)
	}
	if len(c.body) > 0 {
		for _, fn := range a.hooks.OnBody {
			fn(c)
		}
	}
	for _, fn := range a.hooks.PreHandler {
		if err := fn(c); err != nil {
			a.fail(c, err)
			return
		}
	}
	for _, e := range a.preHandlers {
		if err := e.fn(c); err != nil {
			a.fail(c, err)
			return
		}
	}
	if err := a.runWithHandlerTimeout(c, route.handler); err != nil {
		a.fail(c, err)
		return
	}
	for _, e := range a.postHandlers {
		if err := e.fn(c); err != nil {
			a.fail(c, err)
			return
		}
	}
	for _, fn := range a.hooks.PostHandler {
		if err := fn(c); err != nil {
			a.fail(c, err)
			return
		}
	}
	for _, fn := range a.hooks.OnResponseStart {
		fn(c)
	}
	for _, fn := range a.hooks.OnRequestEnd {
		fn(c)
	}
}

func (a *App) runHandler(c *ctx, h Handler) (err error) {
	if a.cfg.DisablePanicRecovery {
		return h(c)
	}
	defer func() {
		if r := recover(); r != nil {
			for _, fn := range a.hooks.OnPanic {
				fn(c, r)
			}
			err = Err(500, "Internal Server Error")
		}
	}()
	return h(c)
}

func (a *App) fail(c *ctx, err error) {
	for _, fn := range a.hooks.OnError {
		fn(c, err)
	}
	for _, fn := range a.hooks.OnErrorRecover {
		if fn(c, err) {
			return
		}
	}
	if c.written || c.streaming {
		return
	}
	for _, fn := range a.errorHandlers {
		if fn(c, err) {
			return
		}
	}
	if a.cfg.ErrorHandler != nil {
		if e := a.cfg.ErrorHandler(c, err); e == nil {
			return
		}
	}
	a.renderError(c, err)
}

// Addr returns the address the main listener is bound to (after Start).
func (a *App) Addr() string { return a.addr }

// InFlight returns the number of currently executing requests.
func (a *App) InFlight() int64 { return a.inFlightReqs.Load() }

// IsShuttingDown reports whether Shutdown has been initiated.
func (a *App) IsShuttingDown() bool { return a.isClosing() }

// OnStartup registers a callback invoked before listeners start.
func (a *App) OnStartup(fn func(*App)) *App {
	a.mu.Lock()
	a.hooks.OnStartup = append(a.hooks.OnStartup, fn)
	a.mu.Unlock()
	return a
}

// OnReady registers a callback invoked once listeners are bound and ready.
func (a *App) OnReady(fn func(*App)) *App {
	a.mu.Lock()
	a.hooks.OnReady = append(a.hooks.OnReady, fn)
	a.mu.Unlock()
	return a
}

// OnShutdown registers a callback invoked when Shutdown begins.
func (a *App) OnShutdown(fn func(*App)) *App {
	a.mu.Lock()
	a.hooks.OnShutdownStart = append(a.hooks.OnShutdownStart, fn)
	a.mu.Unlock()
	return a
}

// OnShutdownComplete registers a callback invoked after listeners, connections, and cleanups drain.
func (a *App) OnShutdownComplete(fn func(*App)) *App {
	a.mu.Lock()
	a.hooks.OnShutdownComplete = append(a.hooks.OnShutdownComplete, fn)
	a.mu.Unlock()
	return a
}

// Shutdown gracefully stops listeners, waits for in-flight requests to drain up to ctx (or ShutdownGrace),
// closes remaining idle keep-alive connections, and runs registered cleanups and lifecycle hooks.
func (a *App) Shutdown(ctx context.Context) error {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), a.cfg.ShutdownGrace)
		defer cancel()
	}
	a.mu.Lock()
	if a.closing {
		a.mu.Unlock()
		return nil
	}
	a.closing = true
	a.closingFlag.Store(true)
	close(a.done)
	lns := append([]net.Listener(nil), a.listeners...)
	a.mu.Unlock()

	defer a.shutdownExtensions()
	for _, fn := range a.hooks.OnShutdownStart {
		fn(a)
	}
	a.fireShutdown()
	defer func() {
		if h := a.broker.Load(); h != nil && h.broker != nil {
			_ = h.broker.Stop(ctx)
		}
		a.runCleanups(ctx)
		for _, fn := range a.hooks.OnShutdownComplete {
			fn(a)
		}
	}()

	for _, ln := range lns {
		_ = ln.Close()
	}

	// Wait for active in-flight handlers to finish before closing keep-alive connections.
	if a.inFlightReqs.Load() > 0 {
		ticker := time.NewTicker(5 * time.Millisecond)
		for a.inFlightReqs.Load() > 0 {
			select {
			case <-ctx.Done():
				ticker.Stop()
				goto forceClose
			case <-ticker.C:
			}
		}
		ticker.Stop()
	}

	// Brief window for idle keep-alive connections to finish naturally.
	{
		done := make(chan struct{})
		go func() { a.conns.Wait(); close(done) }()
		select {
		case <-done:
			return nil
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
		}
	}

forceClose:
	a.mu.Lock()
	for conn := range a.active {
		_ = conn.Close()
	}
	a.mu.Unlock()

	done := make(chan struct{})
	go func() { a.conns.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// isClosing is on the per-request hot path (twice per keep-alive
// request), so it reads the atomic mirror instead of taking a.mu,
// which contended with admitConn/forgetConn at high concurrency.
// Every write to a.closing under a.mu mirrors into closingFlag.
func (a *App) isClosing() bool { return a.closingFlag.Load() }

// inFlightCounter is a sharded in-flight request counter. A single
// atomic Add(1)/Add(-1) per request puts every core on one cache
// line at high concurrency; sharding by ctx pointer spreads the
// RMWs while Load() still returns the exact total (sum of shards),
// so MaxInFlight enforcement, metrics, InFlight() and shutdown
// drain observe the same values as the single counter. A Load()
// racing dispatch can miss a request that increments its shard
// after that shard was read — the same race the single atomic had
// with a request starting after the load.
type inFlightCounter struct {
	shards []inFlightShard
	mask   uintptr
}

type inFlightShard struct {
	n atomic.Int64
	_ [56]byte // one shard per cache line
}

func newInFlightCounter(n int) *inFlightCounter {
	if n <= 0 {
		n = 32
	}
	if n > 256 {
		n = 256
	}
	pow := 1
	for pow < n {
		pow <<= 1
	}
	return &inFlightCounter{shards: make([]inFlightShard, pow), mask: uintptr(pow - 1)}
}

// addFor adds delta on the shard hashed from c and returns the shard
// index; the matching decrement must use addShard with that index so
// a request always nets to zero on one shard.
func (c *inFlightCounter) addFor(ctx *ctx, delta int64) int {
	if c == nil {
		return -1
	}
	x := uintptr(unsafe.Pointer(ctx)) >> 4
	x ^= x >> 33
	x *= 0x9e3779b97f4a7c15
	x ^= x >> 29
	shard := int(x & c.mask)
	c.shards[shard].n.Add(delta)
	return shard
}

func (c *inFlightCounter) addShard(shard int, delta int64) {
	if c == nil || shard < 0 {
		return
	}
	c.shards[shard].n.Add(delta)
}

// Load returns the exact total across shards.
func (c *inFlightCounter) Load() int64 {
	if c == nil {
		return 0
	}
	var total int64
	for i := range c.shards {
		total += c.shards[i].n.Load()
	}
	return total
}

// Store sets the total to v (shard 0) and zeroes the rest. It is not
// safe against concurrent dispatch; it exists for tests and for
// seeding a known count before serving.
func (c *inFlightCounter) Store(v int64) {
	if c == nil {
		return
	}
	for i := range c.shards {
		c.shards[i].n.Store(0)
	}
	c.shards[0].n.Store(v)
}

// ---------------- Ctx ----------------

type param struct{ key, val string }

// Ctx is the request context. It is valid only during the handler call;
// use Clone to retain data in goroutines.
type ctx struct {
	app       *App
	session   *Session
	reqCtx    context.Context
	method    string
	path      string
	host      string
	protocol  string // "http1" | "http2" | "http3" | "mqtt" | "coap" | ...
	operation string // canonical operation override (non-HTTP adapters)
	target    string // canonical target override (e.g. MQTT topic)
	principal Principal
	ext       map[string]any
	// capBox is the typed Kavach cap/claims slot (exchange.go):
	// retained across pooling like jsonBuf, contents cleared in
	// putCtx, so Require pays no ext-map alloc or interface boxing.
	capBox    *capExtBox
	authority string // CONNECT target
	remoteIP  string
	tlsState  *tls.ConnectionState

	params    []param
	paramBuf  [8]param
	route     *Route
	routeName string
	// Last-route memo (router_cache.go): survives putCtx so a pooled
	// ctx serving repeated requests to one route skips the lookup.
	// memoTmpl != nil = param template memo; otherwise memoPath is the
	// exact static request path. Generation-checked on every hit.
	memoRouter *router
	memoRoute  *Route
	memoTmpl   *routeTemplate
	memoGen    uint64
	memoMethod string
	memoPath   string
	headers    map[string][]string // lower-case keys
	// common request headers kept in fields (no map store on hot path)
	hdrHost, hdrUserAgent, hdrAccept, hdrContentType, hdrAuthorization, hdrCookie string
	query                                                                         url.Values
	rawQuery                                                                      string
	body                                                                          []byte
	jsonData                                                                      any
	jsonOK                                                                        bool

	status      int
	contentType string
	respHeader  map[string][]string
	respBody    []byte
	bodyStr     string
	jsonBuf     []byte
	jsonBuilder *JSONBuilder
	written     bool
	streaming   bool
	headOnly    bool
	headLen     int64 // Content-Length to advertise for HEAD without a body
	hasHeadLen  bool

	// transport hooks
	conn      net.Conn
	bufReader io.Reader // buffered reader over conn (H1)
	// Flush target for streaming writes, exactly one set by the
	// transport: flushBW (goroutine H1: write+flush), flushConn
	// (kqueue/IOCP/io_uring: direct conn write), flushFDSet+flushFD
	// (epoll: fd write), or flushFn (custom transports). Fields
	// instead of a per-request closure capturing the writer, which
	// allocated on every keep-alive request.
	flushBW       *bufio.Writer
	flushConn     net.Conn
	flushFD       int
	flushFDSet    bool
	flushFn       func([]byte) error
	bodyReader    io.Reader
	streamStarted bool
	streamEnded   bool

	vars        map[string]any
	outputs     map[string]any
	flowPort    string
	ws          *WSConn
	h3wsR       io.Reader
	h3wsW       io.Writer
	trailers    map[string][]string // response trailers
	reqTrailers map[string][]string // request trailers (lower-case names)
	locals      map[string]any
	stateMu     *sync.Mutex
	nrec        *nodeRec // node-scoped data/context (workflow engine)
	abandoned   bool     // timeout detached context; never return to ctxPool
}

var ctxPool sync.Pool

func getCtx(app *App) *ctx {
	if v := ctxPool.Get(); v != nil {
		c := v.(*ctx)
		c.app = app
		return c
	}
	return newCtx(app)
}

// wantsClose reports whether the handler asked to end the connection
// after this response ("Connection: close"). Middleware such as timeout
// uses it so a connection is never reused while an abandoned handler
// may still reference its read buffer.
func (c *ctx) wantsClose() bool {
	for _, v := range c.respHeader["Connection"] {
		if strings.EqualFold(strings.TrimSpace(v), "close") {
			return true
		}
	}
	return false
}

func putCtx(c *ctx) {
	if resetCtx(c) {
		ctxPool.Put(c)
	}
}

// resetCtxForReuse resets c for the next request on the same
// connection and returns it, or nil when c must not be reused
// (streaming/WS/abandoned: same gate as pooling). Connection-local
// reuse skips sync.Pool get/put churn at high concurrency and keeps
// the last-route memo on the connection that earned it.
func resetCtxForReuse(c *ctx) *ctx {
	if resetCtx(c) {
		return c
	}
	return nil
}

// resetCtx clears every per-request field; false = do not reuse.
func resetCtx(c *ctx) bool {
	if c.abandoned || c.streaming || c.ws != nil ||
		(c.reqCtx != nil && c.reqCtx != context.Background() && c.reqCtx.Err() == context.DeadlineExceeded) {
		return false
	}
	if c.stateMu == nil {
		c.stateMu = &sync.Mutex{}
	}
	c.jsonBuf = c.jsonBuf[:0]
	// Targeted reset of every per-request field. This replaces
	// *c = ctx{...}: ctx is >1KB and the whole-struct assignment pays
	// a typed memclr (pointer-map scan + bulk write barrier) on every
	// request, which profiled as the single hottest dispatch cost.
	// Retained across pooling: headers/respHeader (emptied below),
	// stateMu, jsonBuf/jsonBuilder, and the last-route memo
	// (generation-checked, holds no request data; params are
	// re-extracted on every hit — see router_cache.go).
	// TestPutCtxResetsAllFields fills every field via reflection and
	// fails if a field added later is not reset here.
	c.app, c.session, c.tlsState, c.route = nil, nil, nil, nil
	c.method, c.path, c.host, c.protocol = "", "", "", ""
	c.operation, c.target, c.authority, c.remoteIP = "", "", "", ""
	c.principal = Principal{}
	c.ext, c.query, c.vars, c.outputs, c.locals = nil, nil, nil, nil, nil
	if c.capBox != nil {
		*c.capBox = capExtBox{}
	}
	c.params, c.routeName, c.rawQuery = nil, "", ""
	c.paramBuf = [8]param{}
	c.hdrHost, c.hdrUserAgent, c.hdrAccept = "", "", ""
	c.hdrContentType, c.hdrAuthorization, c.hdrCookie = "", "", ""
	c.body, c.jsonData, c.jsonOK = nil, nil, false
	c.contentType, c.respBody, c.bodyStr = "", nil, ""
	c.written, c.streaming, c.headOnly = false, false, false
	c.headLen, c.hasHeadLen = 0, false
	c.conn, c.bufReader, c.flushFn, c.bodyReader = nil, nil, nil, nil
	c.flushBW, c.flushConn, c.flushFD, c.flushFDSet = nil, nil, 0, false
	c.streamStarted, c.streamEnded = false, false
	c.flowPort, c.ws, c.h3wsR, c.h3wsW = "", nil, nil, nil
	c.trailers, c.reqTrailers, c.nrec = nil, nil, nil
	c.abandoned = false
	// Keep header slices (cap) for reuse; empty values read as absent.
	// Skip iteration for the common empty-map case (text hot path);
	// drop maps that grew unboundedly many distinct keys.
	if len(c.headers) > 64 {
		c.headers = map[string][]string{}
	} else if len(c.headers) > 0 {
		for k, vs := range c.headers {
			c.headers[k] = vs[:0]
		}
	}
	if len(c.respHeader) > 64 {
		c.respHeader = map[string][]string{}
	} else if len(c.respHeader) > 0 {
		for k, vs := range c.respHeader {
			c.respHeader[k] = vs[:0]
		}
	}
	c.reqCtx = context.Background()
	c.status = 200
	return true
}

// hasFlush reports whether the transport gave this ctx a streaming
// write target.
func (c *ctx) hasFlush() bool {
	return c.flushFn != nil || c.flushBW != nil || c.flushConn != nil || c.flushFDSet
}

// flush writes b to the transport flush target, flushing buffered
// writers. It replaces the per-request flushFn closure.
func (c *ctx) flush(b []byte) error {
	switch {
	case c.flushFn != nil:
		return c.flushFn(b)
	case c.flushBW != nil:
		if _, err := c.flushBW.Write(b); err != nil {
			return err
		}
		return c.flushBW.Flush()
	case c.flushConn != nil:
		for len(b) > 0 {
			n, err := c.flushConn.Write(b)
			if n > 0 {
				b = b[n:]
			}
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
		}
		return nil
	case c.flushFDSet:
		return writeFlushFD(c.flushFD, b)
	}
	return Err(501, "streaming not supported on this transport")
}

func newCtx(app *App) *ctx {
	return &ctx{
		app: app, reqCtx: context.Background(), status: 200, stateMu: &sync.Mutex{},
		headers: map[string][]string{}, respHeader: map[string][]string{},
		// vars/outputs/locals are lazily allocated (hot-path saving)
	}
}

// Context returns the request context (cancelled on disconnect/timeout).
func (c *ctx) Context() context.Context { return c.reqCtx }

// SetContext replaces the request context.
func (c *ctx) SetContext(ctx context.Context) { c.reqCtx = ctx }

func (c *ctx) Method() string { return c.method }
func (c *ctx) Path() string   { return c.path }

// RawQuery returns the encoded query string as received by the server.
// Middleware may use it through an optional interface without changing Ctx.
func (c *ctx) RawQuery() string  { return c.rawQuery }
func (c *ctx) Host() string      { return c.host }
func (c *ctx) Protocol() string  { return c.protocol }
func (c *ctx) Authority() string { return c.authority }
func (c *ctx) RemoteIP() string {
	if c.remoteIP == "" && c.conn != nil {
		if ra, ok := c.conn.RemoteAddr().(*net.TCPAddr); ok {
			c.remoteIP = ra.IP.String()
		}
	}
	return c.remoteIP
}

// App returns the owning App.
func (c *ctx) App() *App { return c.app }

// RouteName returns the matched route's name.
func (c *ctx) RouteName() string { return c.routeName }

// Clone returns a shallow copy safe to retain after the handler returns
// (streaming/websocket hooks are dropped).
func (c *ctx) Clone() Ctx {
	cp := *c
	if c.capBox != nil {
		box := *c.capBox
		cp.capBox = &box
	}
	cp.conn, cp.flushFn, cp.ws = nil, nil, nil
	cp.flushBW, cp.flushConn, cp.flushFD, cp.flushFDSet = nil, nil, 0, false
	cp.streaming, cp.written = false, true
	return &cp
}

// cloneForTimeout creates an independent context for a handler goroutine that
// has exceeded the configured timeout. The original context is then not pooled
// or mutated by the detached goroutine.
func (c *ctx) cloneForTimeout() *ctx {
	cp := c.Clone().(*ctx)
	cp.written = false
	cp.abandoned = false
	cp.stateMu = &sync.Mutex{}
	cp.conn, cp.bufReader, cp.flushFn, cp.ws = nil, nil, nil, nil
	cp.flushBW, cp.flushConn, cp.flushFD, cp.flushFDSet = nil, nil, 0, false
	cp.params = append([]param(nil), c.params...)
	cp.body = append([]byte(nil), c.body...)
	cp.respBody = append([]byte(nil), c.respBody...)
	cp.bodyStr = c.bodyStr
	cp.jsonBuf = append([]byte(nil), c.jsonBuf...)
	cp.jsonBuilder = nil
	cp.headers = cloneStringSliceMap(c.headers)
	cp.respHeader = cloneStringSliceMap(c.respHeader)
	cp.trailers = cloneStringSliceMap(c.trailers)
	cp.reqTrailers = cloneStringSliceMap(c.reqTrailers)
	cp.ext = cloneAnyMap(c.ext)
	cp.vars = cloneAnyMap(c.vars)
	cp.outputs = cloneAnyMap(c.outputs)
	cp.locals = cloneAnyMap(c.locals)
	if c.query != nil {
		cp.query = make(url.Values, len(c.query))
		for k, vs := range c.query {
			cp.query[k] = append([]string(nil), vs...)
		}
	}
	return cp
}

func cloneStringSliceMap(src map[string][]string) map[string][]string {
	if src == nil {
		return nil
	}
	dst := make(map[string][]string, len(src))
	for k, vs := range src {
		dst[k] = append([]string(nil), vs...)
	}
	return dst
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// syncFromTimeoutContext merges a completed timeout-clone response back into
// the original context before dispatch continues.
func (c *ctx) syncFromTimeoutContext(src *ctx) {
	c.status = src.status
	c.contentType = src.contentType
	c.respHeader = cloneStringSliceMap(src.respHeader)
	c.respBody = append(c.respBody[:0], src.respBody...)
	c.bodyStr = src.bodyStr
	c.written = src.written
	c.streaming = src.streaming
	c.headOnly = src.headOnly
	c.headLen = src.headLen
	c.hasHeadLen = src.hasHeadLen
	c.trailers = cloneStringSliceMap(src.trailers)
	c.jsonData = src.jsonData
	c.jsonOK = src.jsonOK
}

// SetTrailer sets a response trailer (HTTP/2/H3; gRPC status etc).
func (c *ctx) SetTrailer(key, value string) {
	if c.trailers == nil {
		c.trailers = map[string][]string{}
	}
	c.trailers[key] = append(c.trailers[key], value)
}

// Params returns a route parameter.
func (c *ctx) Params(key string) string {
	for _, p := range c.params {
		if p.key == key {
			return p.val
		}
	}
	return ""
}

// ParamsInt returns a route parameter as int (0 on failure).
func (c *ctx) ParamsInt(key string) int {
	n, _ := strconv.Atoi(c.Params(key))
	return n
}

// AllParams returns all route parameters.
func (c *ctx) AllParams() map[string]string {
	m := make(map[string]string, len(c.params))
	for _, p := range c.params {
		m[p.key] = p.val
	}
	return m
}

// Query returns a query parameter (first value).
func (c *ctx) Query(key string) string {
	c.parseQuery()
	return c.query.Get(key)
}

// QueryInt returns a query parameter as int with a default.
func (c *ctx) QueryInt(key string, def int) int {
	if v := c.Query(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func (c *ctx) parseQuery() {
	if c.query == nil {
		c.query, _ = url.ParseQuery(c.rawQuery)
		if c.query == nil {
			c.query = url.Values{}
		}
	}
}

// Get returns a request header.
func (c *ctx) Get(key string) string {
	switch key {
	case "Host", "host":
		if c.hdrHost != "" {
			return c.hdrHost
		}
		return c.host
	case "User-Agent", "user-agent":
		if c.hdrUserAgent != "" {
			return c.hdrUserAgent
		}
	case "Accept", "accept":
		if c.hdrAccept != "" {
			return c.hdrAccept
		}
	case "Content-Type", "content-type":
		if c.hdrContentType != "" {
			return c.hdrContentType
		}
	case "Authorization", "authorization":
		if c.hdrAuthorization != "" {
			return c.hdrAuthorization
		}
	case "Cookie", "cookie":
		if c.hdrCookie != "" {
			return c.hdrCookie
		}
	case "Expect":
		if vs := c.headers["expect"]; len(vs) > 0 {
			return vs[0]
		}
	}
	if vs := c.headers[strings.ToLower(key)]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

// setCommonHeader stores a common header in a field; false = use map.
func (c *ctx) setCommonHeader(key, val string) bool {
	switch key {
	case "host":
		c.hdrHost = val
	case "user-agent":
		c.hdrUserAgent = val
	case "accept":
		c.hdrAccept = val
	case "content-type":
		c.hdrContentType = val
	case "authorization":
		c.hdrAuthorization = val
	case "cookie":
		c.hdrCookie = val
	default:
		return false
	}
	return true
}

// Headers returns all request headers (lower-case keys).
func (c *ctx) Headers() map[string][]string {
	// Materialize common headers kept in fields.
	for _, kv := range [][2]string{
		{"host", c.hdrHost}, {"user-agent", c.hdrUserAgent},
		{"accept", c.hdrAccept}, {"content-type", c.hdrContentType},
		{"authorization", c.hdrAuthorization}, {"cookie", c.hdrCookie},
	} {
		if kv[1] != "" && len(c.headers[kv[0]]) == 0 {
			c.headers[kv[0]] = []string{kv[1]}
		}
	}
	return c.headers
}

// Body returns the raw request body.
func (c *ctx) Body() []byte {
	if c.body == nil && c.bodyReader != nil {
		c.body, _ = io.ReadAll(c.bodyReader)
		c.bodyReader = nil
	}
	return c.body
}

// BufferedBodyLen returns the length of the already-buffered request
// body without draining a streaming body (0 when streaming). It is
// deliberately not part of the Ctx interface; middleware can
// type-assert for it.
func (c *ctx) BufferedBodyLen() int { return len(c.body) }

// SetBody replaces the request body.
func (c *ctx) SetBody(b []byte) {
	c.body = b
	c.bodyReader = nil
}

// SetRequestHeader sets a request header (stored lowercased for Get).
func (c *ctx) SetRequestHeader(k, v string) {
	if c.headers == nil {
		c.headers = map[string][]string{}
	}
	c.headers[strings.ToLower(k)] = []string{v}
}

// BindJSON decodes the JSON body into v.
func (c *ctx) BindJSON(v any) error {
	if len(c.body) == 0 {
		return Err(400, "empty body")
	}
	if err := json.Unmarshal(c.body, v); err != nil {
		return Err(400, "invalid JSON: "+err.Error())
	}
	return nil
}

// JSONData returns the body decoded as generic JSON (cached).
func (c *ctx) JSONData() any {
	if !c.jsonOK {
		c.jsonOK = true
		if len(c.body) > 0 {
			_ = json.Unmarshal(c.body, &c.jsonData)
		}
	}
	return c.jsonData
}

// FormValue returns a form field (urlencoded or query fallback).
func (c *ctx) FormValue(key string) string {
	if strings.Contains(c.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if vs, err := url.ParseQuery(string(c.body)); err == nil {
			if v := vs.Get(key); v != "" {
				return v
			}
		}
	}
	return c.Query(key)
}

// Cookie returns a request cookie value.
func (c *ctx) Cookie(name string) string {
	for _, part := range strings.Split(c.Get("Cookie"), ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && kv[0] == name {
			return kv[1]
		}
	}
	return ""
}

func cookieEscape(v string) string {
	r := strings.NewReplacer(";", "%3B", ",", "%2C", " ", "%20", "\r", "", "\n", "", "\x00", "", `"`, "%22")
	return r.Replace(v)
}

// SetCookie sets a response cookie.
func (c *ctx) SetCookie(name, value string, maxAge int) {
	if !validHeaderName(name) {
		return
	}
	v := fmt.Sprintf("%s=%s; Path=/; HttpOnly; SameSite=Lax", name, cookieEscape(value))
	if maxAge != 0 {
		v += fmt.Sprintf("; Max-Age=%d", maxAge)
	}
	c.Append("Set-Cookie", v)
}

// Locals stores per-request values (middleware -> handler).
func (c *ctx) Locals(key string, v ...any) any {
	if c.stateMu == nil {
		c.stateMu = &sync.Mutex{}
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if len(v) > 0 {
		if c.locals == nil {
			c.locals = map[string]any{}
		}
		c.locals[key] = v[0]
		return v[0]
	}
	return c.locals[key]
}

// Var gets/sets a workflow variable.
func (c *ctx) Var(key string, v ...any) any {
	if c.stateMu == nil {
		c.stateMu = &sync.Mutex{}
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if len(v) > 0 {
		if c.vars == nil {
			c.vars = map[string]any{}
		}
		c.vars[key] = v[0]
		if c.nrec != nil {
			c.nrec.note(key, v[0])
		}
		return v[0]
	}
	return c.vars[key]
}

// Output gets/sets a workflow node output value.
func (c *ctx) Output(key string, v ...any) any {
	if c.stateMu == nil {
		c.stateMu = &sync.Mutex{}
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if len(v) > 0 {
		if c.outputs == nil {
			c.outputs = map[string]any{}
		}
		c.outputs[key] = v[0]
		return v[0]
	}
	return c.outputs[key]
}

// Status sets the response status and returns c for chaining.
func (c *ctx) Status(code int) Ctx { c.status = code; return c }

// StatusCode returns the current response status.
func (c *ctx) StatusCode() int { return c.status }

// validHeaderField rejects CR/LF/NUL and invalid name chars (injection).
func validHeaderName(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c <= 32 || c >= 127 || strings.IndexByte(`()<>@,;:\"[]?={}`, c) >= 0 {
			return false
		}
	}
	return true
}
func validHeaderValue(v string) bool {
	return !strings.ContainsAny(v, "\r\n\x00")
}

// Set sets a response header. Invalid name/value (CR/LF/NUL) dropped.
func (c *ctx) Set(key, value string) Ctx {
	if !validHeaderName(key) || !validHeaderValue(value) {
		return c
	}
	if key == "Content-Type" {
		c.contentType = value
		return c
	}
	c.respHeader[canonicalHeaderKey(key)] = []string{value}
	return c
}

// Append appends a response header value. Invalid dropped.
func (c *ctx) Append(key, value string) Ctx {
	if !validHeaderName(key) || !validHeaderValue(value) {
		return c
	}
	k := canonicalHeaderKey(key)
	c.respHeader[k] = append(c.respHeader[k], value)
	return c
}

// SendString sends a text response (zero-copy: no []byte conversion).
func (c *ctx) SendString(s string) error {
	if c.contentType == "" {
		c.contentType = "text/plain; charset=utf-8"
	}
	c.respBody = nil
	c.bodyStr = s
	return nil
}

// SendBytes sends a byte response.
func (c *ctx) SendBytes(b []byte) error { c.respBody = b; c.bodyStr = ""; return nil }

func (c *ctx) respLen() int {
	if c.bodyStr != "" {
		return len(c.bodyStr)
	}
	return len(c.respBody)
}

func (c *ctx) appendRespBody(buf []byte) []byte {
	if c.bodyStr != "" {
		return append(buf, c.bodyStr...)
	}
	return append(buf, c.respBody...)
}

// materializeBody converts a string body to bytes (middleware that
// needs []byte, e.g. compression).
func (c *ctx) materializeBody() {
	if c.bodyStr != "" {
		c.respBody = []byte(c.bodyStr)
		c.bodyStr = ""
	}
}

// JSON sends a JSON response. Map, map[string]any, map[string]string
// and scalar/slice fast shapes encode directly into the pooled ctx
// buffer (see json_map.go for the exact escaping/order semantics,
// which match encoding/json); everything else falls back to vayu/json
// appended into the same buffer. Status is left untouched (set it
// with c.Status first); Content-Type is set to application/json. On
// an encode error nothing is written: status, content-type and any
// previous body are preserved.
func (c *ctx) JSON(v any) error {
	switch m := v.(type) {
	case Map:
		if b, ok := encodeMapJSONInto(c.jsonBuf[:0], m); ok {
			return c.sendJSONBuf(b)
		}
	case map[string]any:
		if b, ok := encodeMapJSONInto(c.jsonBuf[:0], Map(m)); ok {
			return c.sendJSONBuf(b)
		}
	case map[string]string:
		return c.sendJSONBuf(encodeStringMapJSONInto(c.jsonBuf[:0], m))
	default:
		if b, ok := appendJSONValue(c.jsonBuf[:0], v); ok {
			return c.sendJSONBuf(b)
		}
	}
	b, err := json.MarshalAppend(c.jsonBuf[:0], v)
	if err != nil {
		c.jsonBuf = b[:0] // keep capacity; body/content-type untouched
		return err
	}
	return c.sendJSONBuf(b)
}

func (c *ctx) sendJSONBuf(b []byte) error {
	c.jsonBuf = b
	c.contentType = "application/json"
	c.respBody = b
	c.bodyStr = ""
	return nil
}

// JSONMap sends a Map as JSON without interface boxing.
func (c *ctx) JSONMap(m Map) error {
	if b, ok := encodeMapJSONInto(c.jsonBuf[:0], m); ok {
		return c.sendJSONBuf(b)
	}
	b, err := json.MarshalAppend(c.jsonBuf[:0], m)
	if err != nil {
		c.jsonBuf = b[:0]
		return err
	}
	return c.sendJSONBuf(b)
}

// JSONString sends pre-encoded JSON (zero allocation).
func (c *ctx) JSONString(s string) error {
	c.contentType = "application/json"
	c.respBody = nil
	c.bodyStr = s
	return nil
}

// JSONBuilder builds a JSON object into the pooled ctx buffer.
// Zero allocation in steady state:
//
//	return c.JSONBuilder().Str("hello", "world").Int("n", 42).Send()
type JSONBuilder struct {
	c     *ctx
	first bool
	err   error
}

func (c *ctx) JSONBuilder() *JSONBuilder {
	c.jsonBuf = append(c.jsonBuf[:0], '{')
	if c.jsonBuilder == nil {
		c.jsonBuilder = &JSONBuilder{}
	}
	c.jsonBuilder.c = c
	c.jsonBuilder.first = true
	c.jsonBuilder.err = nil
	return c.jsonBuilder
}

func (b *JSONBuilder) key(k string) {
	if !b.first {
		b.c.jsonBuf = append(b.c.jsonBuf, ',')
	}
	b.first = false
	b.c.jsonBuf = appendJSONString(b.c.jsonBuf, k)
	b.c.jsonBuf = append(b.c.jsonBuf, ':')
}

func (b *JSONBuilder) Str(k, v string) *JSONBuilder {
	b.key(k)
	b.c.jsonBuf = appendJSONString(b.c.jsonBuf, v)
	return b
}

func (b *JSONBuilder) Int(k string, v int64) *JSONBuilder {
	b.key(k)
	b.c.jsonBuf = strconv.AppendInt(b.c.jsonBuf, v, 10)
	return b
}

// Float adds a float64 field with encoding/json formatting.
// Inf/NaN record an error that Send returns (encoding/json rejects
// them too) instead of emitting invalid JSON.
func (b *JSONBuilder) Float(k string, v float64) *JSONBuilder {
	b.key(k)
	var ok bool
	b.c.jsonBuf, ok = appendJSONFloat(b.c.jsonBuf, v)
	if !ok && b.err == nil {
		b.err = errJSONUnsupportedFloat
	}
	return b
}

func (b *JSONBuilder) Bool(k string, v bool) *JSONBuilder {
	b.key(k)
	b.c.jsonBuf = strconv.AppendBool(b.c.jsonBuf, v)
	return b
}

// Raw inserts a pre-encoded JSON value.
func (b *JSONBuilder) Raw(k, rawJSON string) *JSONBuilder {
	b.key(k)
	b.c.jsonBuf = append(b.c.jsonBuf, rawJSON...)
	return b
}

func (b *JSONBuilder) Send() error {
	if b.err != nil {
		return b.err
	}
	b.c.jsonBuf = append(b.c.jsonBuf, '}')
	b.c.contentType = "application/json"
	b.c.respBody = b.c.jsonBuf
	b.c.bodyStr = ""
	return nil
}

// HTML sends an HTML response.
func (c *ctx) HTML(s string) error {
	c.contentType = "text/html; charset=utf-8"
	c.respBody = nil
	c.bodyStr = s
	return nil
}

// Redirect sends a redirect.
func (c *ctx) Redirect(location string, status ...int) error {
	code := 302
	if len(status) > 0 {
		code = status[0]
	}
	c.status = code
	c.Set("Location", location)
	c.respBody = nil
	return nil
}

// NoContent sends 204.
func (c *ctx) NoContent() error { c.status = 204; c.respBody = nil; return nil }

// ResponseBody returns the buffered response body (middleware/tests).
func (c *ctx) ResponseBody() []byte {
	c.materializeBody()
	return c.respBody
}

// SetResponseBody replaces the buffered response body (middleware).
func (c *ctx) SetResponseBody(b []byte) { c.respBody = b; c.bodyStr = "" }

// HandleDatagram registers a QUIC datagram handler (RFC 9221).
// send replies with a datagram on the same connection.
func (a *App) HandleDatagram(h func(remote string, data []byte, send func([]byte) error)) *App {
	a.datagramHandler = h
	return a
}

// ---- Exported helpers for the mw subpackage ----

func (c *ctx) SetPath(p string)         { c.path = p }
func (c *ctx) SetMethod(m string)       { c.method = m }
func (c *ctx) ContentType() string      { return c.contentType }
func (c *ctx) SetContentType(ct string) { c.contentType = ct }
func (c *ctx) IsStreaming() bool        { return c.streaming }
func (c *ctx) HasResponseHeader(k string) bool {
	return len(c.respHeader[k]) > 0
}

// CacheableResponse reports whether middleware may safely cache this response
// using only its body and content type.
func (c *ctx) CacheableResponse() bool {
	return c.status == 200 && !c.streaming && len(c.respHeader) == 0
}
func (c *ctx) MaterializeBody()                      { c.materializeBody() }
func (c *ctx) SetRequestContext(ctx context.Context) { c.reqCtx = ctx }
func (c *ctx) RouteSkipsAuth() bool {
	return c.route != nil && c.route.skipAuth
}

// SetServerHeader sets/removes Server header ("-" removes).
func (a *App) SetServerHeader(v string) { a.cfg.ServerHeader = v }

// RegisterSkipHandler marks a handler pointer as auth-skipped.
var skipHandlerRegistry sync.Map

func RegisterSkipHandler(ptr uintptr) { skipHandlerRegistry.Store(ptr, true) }
func isSkipHandler(h Handler) bool {
	_, ok := skipHandlerRegistry.Load(reflect.ValueOf(h).Pointer())
	return ok
}

// Hardener hook: mw package registers hardened-mode setup
// so Config{Hardened:true} works when mw is imported.
var hardenerFn func(a *App, secret string)

func RegisterHardener(fn func(a *App, secret string)) { hardenerFn = fn }

// RandomToken returns a random hex token (used by mw).
func RandomToken() string { return randomToken() }

// SkipAuth marks this route public (auth skipped in hardened mode).
func (r *Route) SkipAuth() *Route {
	r.skipAuth = true
	return r
}

// AppName returns configured app name.
func (a *App) AppName() string { return a.cfg.AppName }

// RequestTrailer returns the first request trailer value for name
// (case-insensitive). Trailers arrive after the body, so they are only
// available when the body was buffered (the default); with
// StreamRequestBody they are not surfaced.
func (c *ctx) RequestTrailer(name string) string {
	if vs := c.reqTrailers[strings.ToLower(name)]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

// RequestTrailers returns all request trailers keyed by lower-case name.
func (c *ctx) RequestTrailers() map[string][]string { return c.reqTrailers }

// applyHardenedDefaults fills every unset network limit with its recommended
// value. Explicit values (including negative = off) are left alone.
func (cfg *Config) applyHardenedDefaults() {
	if cfg.ReadHeaderTimeout == 0 {
		cfg.ReadHeaderTimeout = 10 * time.Second
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = defaultMaxConns
	}
	if cfg.MinBodyRate == 0 {
		cfg.MinBodyRate = 1024
	}
	if cfg.HTTP2MaxControlFramesPerSec == 0 {
		cfg.HTTP2MaxControlFramesPerSec = 1000
	}
	if cfg.HTTP2MaxResetsPerSec == 0 {
		cfg.HTTP2MaxResetsPerSec = 200
	}
	if cfg.QUICMaxConns == 0 {
		cfg.QUICMaxConns = 10000
	}
	if cfg.QUICMaxInflight == 0 {
		cfg.QUICMaxInflight = 4096
	}
	cfg.WebSocketCheckOrigin = true
}
