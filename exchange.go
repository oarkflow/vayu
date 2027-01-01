package vayu

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/oarkflow/vayu/codecs"
	"github.com/oarkflow/vayu/kernel"
)

// ---- Canonical Exchange kernel surface (v7 architecture) ----
//
// Every protocol adapter translates wire format into one canonical
// exchange: operation + target + metadata + streaming body +
// principal + typed extensions. HTTP/1.1, HTTP/2, HTTP/3, WS, SSE,
// gRPC and DoH already dispatched through Ctx; MQTT, CoAP and
// custom adapters now dispatch through the same pipeline (router,
// middleware, auth, error mapping) instead of living beside it.

type Principal = kernel.Principal
type Capability = kernel.Capability
type Exchange = kernel.Exchange

const (
	CapStreaming     = kernel.CapStreaming
	CapTrailers      = kernel.CapTrailers
	CapMultiplex     = kernel.CapMultiplex
	CapDatagrams     = kernel.CapDatagrams
	CapRetained      = kernel.CapRetained
	CapQoS           = kernel.CapQoS
	CapPush          = kernel.CapPush
	CapBidirectional = kernel.CapBidirectional
	CapUpgrade       = kernel.CapUpgrade
)

// Canonical error mapping to per-protocol codes.
func GRPCCodeFor(err error) int    { return kernel.GRPCCode(ErrorStatus(err)) }
func CoAPCodeFor(err error) byte   { return kernel.CoAPCode(ErrorStatus(err)) }
func MQTTReasonFor(err error) byte { return kernel.MQTTReasonCode(ErrorStatus(err)) }

// ---- ctx as Exchange ----

func (c *ctx) Operation() string {
	if c.operation != "" {
		return c.operation
	}
	return c.method
}
func (c *ctx) Target() string {
	if c.target != "" {
		return c.target
	}
	return c.path
}
func (c *ctx) Metadata(key string) string { return c.Get(key) }
func (c *ctx) Principal() Principal       { return c.principal }
func (c *ctx) SetPrincipal(p Principal)   { c.principal = p }

// capExtBox is the typed slot behind CapExtKey/CapClaimsExtKey.
// Require/ExchangeIdentity store through setCapExt, avoiding the
// ext map allocation and two interface boxings per secured request;
// Ext/SetExt with those keys and Cap/CapClaims values route here
// too, so the observable behavior is unchanged.
type capExtBox struct {
	cap      Cap
	claims   CapClaims
	capOK    bool
	claimsOK bool
}

func (c *ctx) setCapExt(capv Cap) {
	if c.capBox == nil {
		c.capBox = &capExtBox{}
	}
	c.capBox.cap, c.capBox.claims = capv, capv.claims
	c.capBox.capOK, c.capBox.claimsOK = true, true
	if c.ext != nil {
		delete(c.ext, CapExtKey)
		delete(c.ext, CapClaimsExtKey)
	}
}

// storeCapExt stores capv on c, using the typed slot when c is the
// concrete ctx and the generic ext map otherwise.
func storeCapExt(c Ctx, capv Cap) {
	if cc, ok := c.(*ctx); ok {
		cc.setCapExt(capv)
		return
	}
	c.SetExt(CapExtKey, capv)
	c.SetExt(CapClaimsExtKey, capv.claims)
}

func (c *ctx) Ext(key string) any {
	if c.capBox != nil {
		if key == CapExtKey && c.capBox.capOK {
			return c.capBox.cap
		}
		if key == CapClaimsExtKey && c.capBox.claimsOK {
			return c.capBox.claims
		}
	}
	if c.ext == nil {
		return nil
	}
	return c.ext[key]
}
func (c *ctx) SetExt(key string, v any) {
	switch key {
	case CapExtKey:
		if capv, ok := v.(Cap); ok {
			c.setCapExt(capv)
			return
		}
		if v == nil && c.capBox != nil {
			c.capBox.cap, c.capBox.capOK = Cap{}, false
		}
	case CapClaimsExtKey:
		if cl, ok := v.(CapClaims); ok {
			if c.capBox == nil {
				c.capBox = &capExtBox{}
			}
			c.capBox.claims, c.capBox.claimsOK = cl, true
			if c.ext != nil {
				delete(c.ext, CapClaimsExtKey)
			}
			return
		}
		if v == nil && c.capBox != nil {
			c.capBox.claims, c.capBox.claimsOK = CapClaims{}, false
		}
	}
	if c.ext == nil {
		c.ext = map[string]any{}
	}
	c.ext[key] = v
}

var _ Exchange = (*ctx)(nil)

// ---- protocol adapter registry + capabilities ----

var (
	adapterMu   sync.RWMutex
	adapters    = map[string][]Capability{}
	freezeCount int // refcount: multiple apps may serve in one process
	frozenMu    sync.RWMutex
)

func init() {
	adapters["http1"] = []Capability{CapStreaming, CapUpgrade}
	adapters["http2"] = []Capability{CapStreaming, CapTrailers, CapMultiplex, CapBidirectional}
	adapters["http3"] = []Capability{CapStreaming, CapTrailers, CapMultiplex, CapBidirectional, CapDatagrams}
	adapters["websocket"] = []Capability{CapStreaming, CapBidirectional, CapUpgrade, CapPush}
	adapters["sse"] = []Capability{CapStreaming, CapPush}
	adapters["grpc"] = []Capability{CapStreaming, CapTrailers, CapMultiplex, CapBidirectional}
	adapters["mqtt"] = []Capability{CapRetained, CapQoS, CapPush}
	adapters["coap"] = []Capability{CapDatagrams}
	adapters["doh"] = []Capability{}
	adapters["tcp"] = []Capability{CapStreaming, CapBidirectional}
	adapters["udp"] = []Capability{CapDatagrams}
}

// RegisterProtocolAdapter declares a protocol adapter and the
// capabilities it supports, for startup validation. Panics while
// serving (registries frozen); register before Listen.
func RegisterProtocolAdapter(name string, caps ...Capability) {
	panicIfFrozen("protocol adapter")
	adapterMu.Lock()
	defer adapterMu.Unlock()
	adapters[name] = append([]Capability{}, caps...)
}

// ProtocolCapabilities returns the declared capabilities of a protocol.
func ProtocolCapabilities(name string) []Capability {
	adapterMu.RLock()
	defer adapterMu.RUnlock()
	return append([]Capability{}, adapters[name]...)
}

// ProtocolAdapters lists registered adapter names, sorted.
func ProtocolAdapters() []string {
	adapterMu.RLock()
	defer adapterMu.RUnlock()
	out := make([]string, 0, len(adapters))
	for k := range adapters {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func freezeRegistries() {
	frozenMu.Lock()
	freezeCount++
	frozenMu.Unlock()
	codecs.Freeze()
}

func unfreezeRegistries() {
	frozenMu.Lock()
	if freezeCount > 0 {
		freezeCount--
	}
	zero := freezeCount == 0
	frozenMu.Unlock()
	if zero {
		codecs.Unfreeze()
	}
}

// forceUnfreezeRegistries resets the freeze refcount (test
// isolation when earlier tests leaked a serving app).
func forceUnfreezeRegistries() {
	frozenMu.Lock()
	freezeCount = 0
	frozenMu.Unlock()
	codecs.Unfreeze()
}

func panicIfFrozen(what string) {
	frozenMu.RLock()
	defer frozenMu.RUnlock()
	if freezeCount > 0 {
		panic("vayu: " + what + " registry frozen while serving; register before Listen")
	}
}

// RegistriesFrozen reports whether registries are frozen (serving).
func RegistriesFrozen() bool {
	frozenMu.RLock()
	defer frozenMu.RUnlock()
	return freezeCount > 0
}

// enabledProtocolNames maps the Config.Protocols bitmask to adapter names.
func (a *App) enabledProtocolNames() []string {
	var out []string
	p := a.cfg.Protocols
	if p&HTTP1 != 0 {
		out = append(out, "http1")
	}
	if p&HTTP2 != 0 {
		out = append(out, "http2")
	}
	if p&HTTP3 != 0 {
		out = append(out, "http3")
	}
	if p&WebSocketProto != 0 {
		out = append(out, "websocket")
	}
	if p&SSEProto != 0 {
		out = append(out, "sse")
	}
	if p&GRPCProto != 0 {
		out = append(out, "grpc")
	}
	if p&MQTTProto != 0 {
		out = append(out, "mqtt")
	}
	if p&CoAPProto != 0 {
		out = append(out, "coap")
	}
	if p&DoHProto != 0 {
		out = append(out, "doh")
	}
	if p&RawTCP != 0 {
		out = append(out, "tcp")
	}
	if p&RawUDP != 0 {
		out = append(out, "udp")
	}
	if len(a.mqttRoutes) > 0 {
		out = append(out, "mqtt")
	}
	return out
}

// ValidateArchitecture is the startup gate: middleware ordering,
// plugin compatibility and route capability requirements are all
// checked before the first listener opens. Listen/Start call it
// automatically; call it directly in tests/CI to fail earlier.
func (a *App) ValidateArchitecture() error {
	if err := ValidateMiddlewareOrder(a.middlewareNames); err != nil {
		return err
	}
	a.mu.Lock()
	plugins := make([]Plugin, 0, len(a.plugins))
	for _, p := range a.plugins {
		plugins = append(plugins, p)
	}
	a.mu.Unlock()
	for _, p := range plugins {
		if mp, ok := p.(ManifestPlugin); ok {
			if err := CheckPluginCompat(mp.Manifest()); err != nil {
				return err
			}
		}
	}
	// Capability check: every required capability must be provided
	// by at least one enabled protocol (union semantics, documented
	// in docs/ARCHITECTURE.md).
	provided := map[Capability]bool{}
	for _, name := range a.enabledProtocolNames() {
		for _, c := range ProtocolCapabilities(name) {
			provided[c] = true
		}
	}
	for _, r := range a.routes {
		for _, need := range r.requires {
			if !provided[need] {
				return fmt.Errorf("vayu: route %s %s requires capability %q, not provided by enabled protocols %v",
					r.Method, r.Pattern, need, a.enabledProtocolNames())
			}
		}
	}
	return nil
}

// startup runs once per serving period: validate, start
// extensions, freeze registries. Shutdown reverses it, so .env
// reload can restart the same App.
func (a *App) startup() error {
	a.mu.Lock()
	if a.started {
		a.mu.Unlock()
		return nil
	}
	a.mu.Unlock()
	if err := a.validateSecurityStartup(); err != nil {
		return err
	}
	if err := a.ValidateArchitecture(); err != nil {
		return err
	}
	if err := a.StartExtensions(); err != nil {
		return err
	}
	freezeRegistries()
	a.mu.Lock()
	a.started = true
	a.mu.Unlock()
	return nil
}

func (a *App) shutdownExtensions() {
	a.mu.Lock()
	was := a.started
	a.started = false
	a.mu.Unlock()
	if was {
		a.StopExtensions()
		unfreezeRegistries()
	}
}

// UseNamed adds global middleware under a name, so declared
// ordering constraints (RegisterMiddlewareMeta) can be validated
// at startup. Plain Use() middleware is unnamed and unconstrained.
func (a *App) UseNamed(name string, mw Middleware) *App {
	a.noteLateUse() // same late-Use rule as Use(): see App.Use
	a.middleware = append(a.middleware, mw)
	a.middlewareNames = append(a.middlewareNames, name)
	return a
}

// ---- route execution hints + capability requirements ----

// Streaming marks the route for per-route streaming request body:
// the handler is dispatched after headers and pulls the body via
// BodyReader()/MultipartReader(), without enabling the global
// Config.StreamRequestBody for every route.
func (r *Route) Streaming() *Route {
	r.streaming = true
	if r.app != nil {
		// Hot-path gates: transports skip the second router match
		// per request while no streaming/blocking route exists.
		// The flag store after the field write publishes it to
		// readers that load the flag first.
		r.app.streamingRoutes.Store(true)
		r.app.promotionRoutes.Store(true)
	}
	return r
}

// Blocking marks the route's handler as blocking/streaming work:
// on the epoll reactor it is promoted off the event loop onto its
// own goroutine (adaptive execution) instead of stalling the loop.
func (r *Route) Blocking() *Route {
	r.blocking = true
	if r.app != nil {
		r.app.promotionRoutes.Store(true)
	}
	return r
}

// Require declares capabilities the route needs; validated at startup.
func (r *Route) Require(caps ...Capability) *Route {
	r.requires = append(r.requires, caps...)
	return r
}

func (a *App) routeFor(method, host, path string) *Route {
	rt, _, _ := a.router.match(method, host, path, nil)
	return rt
}

// hasStreamingRoutes is the exact scan, for cold paths (transport
// selection at Start). Per-request gates use a.streamingRoutes.
func (a *App) hasStreamingRoutes() bool {
	for _, r := range a.routes {
		if r.streaming {
			return true
		}
	}
	return false
}

type mqttRoute struct {
	filter string
	h      Handler
}

// ---- generic exchange dispatch (custom protocol adapter SDK) ----

// ExchangeRequest is one inbound exchange from any protocol adapter.
type ExchangeRequest struct {
	Protocol   string
	Operation  string
	Target     string // path-like target for routing, e.g. /sensors/temp
	Metadata   map[string]string
	Body       []byte
	BodyReader io.Reader // takes precedence over Body when set
	Principal  Principal
	Ext        map[string]any
	RemoteIP   string
}

// ExchangeResponse is the handler's reply, for the adapter to encode.
type ExchangeResponse struct {
	Status      int
	ContentType string
	Headers     map[string][]string
	Body        []byte
}

// DispatchExchange runs one exchange through the full pipeline
// (router, middleware, auth, error handling) and returns the
// reply. This is how MQTT, CoAP and custom adapters enter the
// kernel; the same handler serves every protocol.
func (a *App) DispatchExchange(ctx context.Context, req ExchangeRequest) ExchangeResponse {
	c := newCtx(a)
	c.protocol = req.Protocol
	c.method = strings.ToUpper(req.Operation)
	c.operation = req.Operation
	c.target = req.Target
	c.path = req.Target
	if i := strings.IndexByte(c.path, '?'); i >= 0 {
		c.rawQuery = c.path[i+1:]
		c.path = c.path[:i]
	}
	if !strings.HasPrefix(c.path, "/") {
		c.path = "/" + c.path
	}
	c.remoteIP = req.RemoteIP
	c.principal = req.Principal
	for k, v := range req.Metadata {
		c.setCommonHeader(strings.ToLower(k), v)
		if _, ok := c.headers[strings.ToLower(k)]; !ok {
			c.headers[strings.ToLower(k)] = []string{v}
		}
	}
	for k, v := range req.Ext {
		c.SetExt(k, v)
	}
	if req.BodyReader != nil {
		c.bodyReader = req.BodyReader
	} else {
		c.body = req.Body
		c.bodyReader = bytes.NewReader(req.Body)
	}
	if ctx != nil {
		c.reqCtx = ctx
	}
	a.dispatch(c)
	resp := ExchangeResponse{
		Status: c.status, ContentType: c.contentType,
		Headers: c.respHeader, Body: c.ResponseBody(),
	}
	if resp.Status == 0 {
		resp.Status = 200
	}
	return resp
}

// routeNeedsPromotion reports whether the matched route must run
// off the event loop (adaptive execution).
func (a *App) routeNeedsPromotion(c *ctx) bool {
	if !a.promotionRoutes.Load() {
		return false // no .Blocking()/.Streaming() route: skip second match
	}
	rt := a.routeFor(c.method, c.host, c.path)
	return rt != nil && (rt.blocking || rt.streaming)
}

// DoExchange is the outbound mirror of DispatchExchange: the same
// canonical exchange shape, sent through the robust client
// (circuit breaker, idempotent-only retry, SSRF guard, caps).
// Target is the full URL for outbound exchanges.
func (cl *Client) DoExchange(ctx context.Context, req ExchangeRequest) (ExchangeResponse, error) {
	body := req.Body
	if req.BodyReader != nil {
		b, err := io.ReadAll(req.BodyReader)
		if err != nil {
			return ExchangeResponse{}, err
		}
		body = b
	}
	status, respBody, err := cl.DoContext(ctx, ClientRequest{
		Method: req.Operation, URL: req.Target, Body: body, Headers: req.Metadata,
	})
	if err != nil {
		return ExchangeResponse{Status: status}, err
	}
	return ExchangeResponse{Status: status, Body: respBody}, nil
}
