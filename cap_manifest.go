package vayu

// Kavach Require / ExchangeIdentity middleware and the route authority
// manifest. Require records its CapSpec in a manifest registry at
// construction; CI diffs Manifest() against the previous release with
// DiffManifest / CheckManifest (or cmd/vayu-manifest) and fails on
// widening. Routes without Require run today's lean path untouched.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- Require ----

type requireConfig struct {
	cfg          *CapConfig
	issuer       *CapIssuer
	header       string
	scheme       string
	sink         SecurityEventSink
	skip         func(c Ctx) bool
	name         string
	resourceFn   func(c Ctx) string
	tenantFn     func(c Ctx) string
	amountFn     func(c Ctx) int64
	bytesFn      func(c Ctx) int64
	errorHandler func(c Ctx, err error) error
	// spec.Resource/spec.Tenant pre-split at construction so the
	// per-request substitution is one allocation, not Split+Join.
	resourceSegs []paramSegment
	tenantSegs   []paramSegment
}

// RequireOption configures Require. Every parameter is configurable.
type RequireOption func(*requireConfig)

// RequireIssuer sets the verifying issuer explicitly.
func RequireIssuer(iss *CapIssuer) RequireOption {
	return func(r *requireConfig) { r.issuer = iss }
}

// RequireConfig takes issuer/header/scheme/sink/skip/manifest from a
// CapConfig (e.g. Config.Caps).
func RequireConfig(cfg *CapConfig) RequireOption {
	return func(r *requireConfig) { r.cfg = cfg }
}

// RequireHeader sets the token header (default "Authorization").
func RequireHeader(h string) RequireOption {
	return func(r *requireConfig) { r.header = h }
}

// RequireScheme sets the auth scheme (default "Cap"; "-" = raw token).
func RequireScheme(s string) RequireOption {
	return func(r *requireConfig) { r.scheme = s }
}

// RequireSink sets the cap.deny event sink.
func RequireSink(s SecurityEventSink) RequireOption {
	return func(r *requireConfig) { r.sink = s }
}

// RequireSkip exempts requests matching fn (Skip, never PublicPaths).
func RequireSkip(fn func(c Ctx) bool) RequireOption {
	return func(r *requireConfig) { r.skip = fn }
}

// RequireName sets the manifest entry name (prefer "METHOD /pattern").
func RequireName(name string) RequireOption {
	return func(r *requireConfig) { r.name = name }
}

// RequireResourceFunc derives the requested resource from the request,
// overriding spec.Resource placeholder substitution.
func RequireResourceFunc(fn func(c Ctx) string) RequireOption {
	return func(r *requireConfig) { r.resourceFn = fn }
}

// RequireTenantFunc derives the requested tenant from the request.
func RequireTenantFunc(fn func(c Ctx) string) RequireOption {
	return func(r *requireConfig) { r.tenantFn = fn }
}

// RequireAmountFunc derives the amount (minor units) checked against
// the cap's max_amount. Default 0.
func RequireAmountFunc(fn func(c Ctx) int64) RequireOption {
	return func(r *requireConfig) { r.amountFn = fn }
}

// RequireBytesFunc derives the byte count checked against max_bytes.
// Default: len(body) when the cap or spec sets a byte ceiling (this
// materializes a streaming body; set BytesFunc for streaming routes).
func RequireBytesFunc(fn func(c Ctx) int64) RequireOption {
	return func(r *requireConfig) { r.bytesFn = fn }
}

// RequireErrorHandler customizes deny responses.
func RequireErrorHandler(fn func(c Ctx, err error) error) RequireOption {
	return func(r *requireConfig) { r.errorHandler = fn }
}

// Require returns middleware enforcing spec: extract the cap from
// "Authorization: Cap <token>" (configurable), verify it, check
// action/resource/tenant/audience/purpose/PoP/source-pin and the
// spec's ceilings (a cap broader than the spec's max_uses/max_bytes/
// max_amount/rate/TTL ceilings is denied), spend one use, store the
// cap at c.SetExt("kavach.cap", cap) and claims at "kavach.claims".
//
// spec.Resource and spec.Tenant may contain ":param" placeholders
// substituted from route params (e.g. Resource "invoice/:id").
// RequirePoP checks the cap carries a PoP thumbprint; verifying the
// proof itself is the transport-proof layer's job (P2), not Require's.
// Tenant/audience/purpose, when set in the spec, must match the cap
// exactly — an unbound cap does not satisfy a tenant-bound route.
// Action/resource may be covered by a broader wildcard cap.
//
// Denies are 401 (missing/invalid/expired/revoked) or 403 (valid cap,
// insufficient scope, exhausted, canary) and fire cap.deny to the sink
// when configured. Without an issuer (option, CapConfig, or
// SetDefaultCapConfig) Require fails closed with 500.
//
// The spec is recorded in the manifest at construction; use
// RequireNamed for a stable route name. An invalid spec panics at
// construction (startup config error, never a request-time surprise).
func Require(spec CapSpec, opts ...RequireOption) Middleware {
	return requireMiddleware("", spec, opts)
}

// RequireNamed is Require with an explicit manifest name, conventionally
// "POST /invoices/:id/pay". Ctx does not expose the route pattern, so
// the name cannot be derived reliably at construction.
func RequireNamed(name string, spec CapSpec, opts ...RequireOption) Middleware {
	return requireMiddleware(name, spec, opts)
}

// Require is cfg.Require: issuer/header/sink/skip/manifest from cfg.
func (cfg *CapConfig) Require(spec CapSpec, opts ...RequireOption) Middleware {
	return requireMiddleware("", spec, append([]RequireOption{RequireConfig(cfg)}, opts...))
}

// RequireNamed is cfg.Require with an explicit manifest name.
func (cfg *CapConfig) RequireNamed(name string, spec CapSpec, opts ...RequireOption) Middleware {
	return requireMiddleware(name, spec, append([]RequireOption{RequireConfig(cfg)}, opts...))
}

func validateSpec(spec CapSpec) error {
	if !validActionPattern(spec.Action) {
		return fmt.Errorf("%w: spec action %q invalid", ErrCapInvalid, spec.Action)
	}
	// Resource may carry :param placeholders; validate after masking.
	masked := maskParams(spec.Resource)
	if !validResourcePattern(masked) {
		return fmt.Errorf("%w: spec resource %q invalid", ErrCapInvalid, spec.Resource)
	}
	if spec.MaxUses < 0 || spec.MaxBytes < 0 || spec.MaxAmount < 0 || spec.RatePerMin < 0 || spec.TTL < 0 {
		return fmt.Errorf("%w: spec negative limit", ErrCapInvalid)
	}
	for _, v := range []string{spec.Tenant, spec.Audience, spec.Purpose} {
		if !validCapString(v) {
			return fmt.Errorf("%w: spec field invalid or too long", ErrCapInvalid)
		}
	}
	return nil
}

func maskParams(s string) string {
	parts := strings.Split(s, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, ":") {
			parts[i] = "x"
		}
	}
	return strings.Join(parts, "/")
}

// paramSegment is one "/"-separated piece of a spec pattern: either a
// literal or a ":param" placeholder (param != ""). A segment is a
// placeholder iff it starts with ':' and has more characters —
// exactly the old substituteParams rule, so ":id:extra" looks up the
// param named "id:extra" and a bare ":" stays literal.
type paramSegment struct {
	lit   string
	param string
}

func parseParamSegments(pattern string) []paramSegment {
	if !strings.Contains(pattern, ":") {
		return nil // no placeholder possible; caller uses pattern as-is
	}
	parts := strings.Split(pattern, "/")
	segs := make([]paramSegment, len(parts))
	for i, part := range parts {
		if strings.HasPrefix(part, ":") && len(part) > 1 {
			segs[i] = paramSegment{param: part[1:]}
		} else {
			segs[i] = paramSegment{lit: part}
		}
	}
	return segs
}

// substituteSegments renders pattern with route params. segs nil
// (pattern has no ':') returns pattern unchanged, zero allocs.
func substituteSegments(pattern string, segs []paramSegment, c Ctx) string {
	if segs == nil {
		return pattern
	}
	// Resolve each param once (Params may be a map lookup).
	var stackVals [8]string
	vals := stackVals[:0]
	if len(segs) > len(stackVals) {
		vals = make([]string, 0, len(segs))
	}
	total := len(segs) - 1 // '/' separators
	for _, seg := range segs {
		if seg.param != "" {
			v := c.Params(seg.param)
			vals = append(vals, v)
			total += len(v)
		} else {
			vals = append(vals, "")
			total += len(seg.lit)
		}
	}
	var b strings.Builder
	b.Grow(total)
	for i, seg := range segs {
		if i > 0 {
			b.WriteByte('/')
		}
		if seg.param != "" {
			b.WriteString(vals[i])
		} else {
			b.WriteString(seg.lit)
		}
	}
	return b.String()
}

func substituteParams(pattern string, c Ctx) string {
	return substituteSegments(pattern, parseParamSegments(pattern), c)
}

func requireMiddleware(name string, spec CapSpec, opts []RequireOption) Middleware {
	if err := validateSpec(spec); err != nil {
		panic(err)
	}
	rc := &requireConfig{name: name,
		resourceSegs: parseParamSegments(spec.Resource),
		tenantSegs:   parseParamSegments(spec.Tenant)}
	for _, o := range opts {
		if o != nil {
			o(rc)
		}
	}
	entryName := rc.name
	if entryName == "" {
		entryName = strings.TrimSpace(spec.Action + " " + spec.Resource)
		if entryName == "" {
			entryName = "cap"
		}
	}
	registry := globalManifest
	if rc.cfg != nil {
		registry = rc.cfg.registry()
	}
	registry.record(entryName, spec)

	return func(next Handler) Handler {
		return func(c Ctx) error {
			skip := rc.skip
			if skip == nil && rc.cfg != nil {
				skip = rc.cfg.Skip
			}
			if skip != nil && skip(c) {
				return next(c)
			}
			iss, cfg := rc.resolve()
			sink := rc.sink
			if sink == nil && cfg != nil {
				sink = cfg.Sink
			}
			if sink == nil && iss != nil {
				sink = iss.sink
			}
			if iss == nil {
				return denyRequire(c, rc, spec, sink, 500, "no_issuer", "capability issuer not configured", "")
			}
			header := rc.header
			if header == "" {
				header = cfg.header()
			}
			scheme := rc.scheme
			if scheme == "" {
				scheme = cfg.scheme()
			}
			token, ok := extractCapToken(c.Get(header), scheme)
			if !ok {
				return denyRequire(c, rc, spec, sink, 401, "missing", "capability required", "")
			}
			// One clock read for verify + spec check. Success emits
			// no security event (only cap.deny / canary.present do),
			// so there is no per-verify audit event to cheapen.
			now := iss.clock()
			cap, err := iss.verifyAt(token, now)
			if err != nil {
				if errors.Is(err, ErrCapCanary) {
					// canary.present already fired by Verify.
					if rc.errorHandler != nil {
						return rc.errorHandler(c, Err(403, "forbidden"))
					}
					return Err(403, "forbidden")
				}
				return denyRequire(c, rc, spec, sink, 401, denyReason(err), "invalid capability", "")
			}
			if status, reason := checkSpec(cap, spec, c, rc, now); status != 0 {
				return denyRequire(c, rc, spec, sink, status, reason, "capability does not cover this route", cap.claims.ID)
			}
			if err := cap.consume(); err != nil {
				return denyRequire(c, rc, spec, sink, 403, denyReason(err), "capability exhausted", cap.claims.ID)
			}
			c.SetExt(CapExtKey, cap)
			c.SetExt(CapClaimsExtKey, cap.claims)
			return next(c)
		}
	}
}

// denyRequire is Require's deny path as a plain function: the
// previous per-request closure allocated its captured context even
// on the success path. Event shape and response are unchanged.
func denyRequire(c Ctx, rc *requireConfig, spec CapSpec, sink SecurityEventSink, status int, reason, msg, capID string) error {
	if sink != nil {
		_ = sink.AppendSecurityEvent(SecurityEvent{
			Time: time.Now(), Kind: "cap.deny",
			Detail: map[string]string{
				"reason": reason, "action": spec.Action,
				"resource": spec.Resource, "route": c.RouteName(),
				"path": c.Path(), "id": capID,
			},
		})
	}
	if status == 401 {
		c.Set("WWW-Authenticate", `Cap realm="vayu"`)
	}
	err := Err(status, msg)
	if rc.errorHandler != nil {
		return rc.errorHandler(c, err)
	}
	return err
}

func (rc *requireConfig) resolve() (*CapIssuer, *CapConfig) {
	cfg := rc.cfg
	if cfg == nil {
		cfg = defaultCapConfig.Load()
	}
	if rc.issuer != nil {
		return rc.issuer, cfg
	}
	if cfg != nil {
		iss, err := cfg.ResolveIssuer()
		if err == nil {
			return iss, cfg
		}
	}
	return nil, cfg
}

func extractCapToken(headerValue, scheme string) (string, bool) {
	v := strings.TrimSpace(headerValue)
	if v == "" {
		return "", false
	}
	if scheme == "-" {
		return v, true
	}
	// Equivalent to HasPrefix(EqualFold, scheme+" ") without
	// allocating the concatenated prefix per request.
	if len(v) <= len(scheme)+1 || v[len(scheme)] != ' ' ||
		!strings.EqualFold(v[:len(scheme)], scheme) {
		return "", false
	}
	token := strings.TrimSpace(v[len(scheme)+1:])
	return token, token != ""
}

func denyReason(err error) string {
	switch {
	case errors.Is(err, ErrCapExpired):
		return "expired"
	case errors.Is(err, ErrCapNotYetValid):
		return "not_yet_valid"
	case errors.Is(err, ErrCapRevoked):
		return "revoked"
	case errors.Is(err, ErrCapSignature):
		return "signature"
	case errors.Is(err, ErrCapExhausted):
		return "exhausted"
	case errors.Is(err, ErrCapRate):
		return "rate"
	case errors.Is(err, ErrCapRegistryFull):
		return "registry_full"
	default:
		return "invalid"
	}
}

// checkSpec returns (0,"") when cap satisfies spec for this request.
func checkSpec(cap Cap, spec CapSpec, c Ctx, rc *requireConfig, now time.Time) (int, string) {
	cl := cap.claims
	if spec.Action != "" && !actionSubset(spec.Action, cl.Action) {
		return 403, "action"
	}
	resource := spec.Resource
	if rc.resourceFn != nil {
		resource = rc.resourceFn(c)
	} else {
		resource = substituteSegments(resource, rc.resourceSegs, c)
	}
	if resource != "" && !resourceSubset(resource, cl.Resource) {
		return 403, "resource"
	}
	tenant := spec.Tenant
	if rc.tenantFn != nil {
		tenant = rc.tenantFn(c)
	} else {
		tenant = substituteSegments(tenant, rc.tenantSegs, c)
	}
	if tenant != "" && cl.Tenant != tenant {
		return 403, "tenant"
	}
	if spec.Audience != "" && cl.Audience != spec.Audience {
		return 403, "audience"
	}
	if spec.Purpose != "" && cl.Purpose != spec.Purpose {
		return 403, "purpose"
	}
	if spec.RequirePoP && cl.PoPThumb == "" {
		return 403, "pop_required"
	}
	if cl.SourcePin != "" && !sourcePinMatches(cl.SourcePin, c.RemoteIP()) {
		return 403, "source_pin"
	}
	// Spec ceilings: the route declares the broadest cap it accepts.
	if spec.MaxUses > 0 && (cl.MaxUses == 0 || cl.MaxUses > spec.MaxUses) {
		return 403, "max_uses_ceiling"
	}
	if spec.MaxBytes > 0 && (cl.MaxBytes == 0 || cl.MaxBytes > spec.MaxBytes) {
		return 403, "max_bytes_ceiling"
	}
	if spec.MaxAmount > 0 && (cl.MaxAmount == 0 || cl.MaxAmount > spec.MaxAmount) {
		return 403, "max_amount_ceiling"
	}
	if spec.RatePerMin > 0 && (cl.RatePerMin == 0 || cl.RatePerMin > spec.RatePerMin) {
		return 403, "rate_ceiling"
	}
	if spec.TTL > 0 && cl.ExpiresAt.Sub(now) > spec.TTL {
		return 403, "ttl_ceiling"
	}
	var amount, nbytes int64
	if rc.amountFn != nil {
		amount = rc.amountFn(c)
	}
	if rc.bytesFn != nil {
		nbytes = rc.bytesFn(c)
	} else if cl.MaxBytes > 0 || spec.MaxBytes > 0 {
		nbytes = int64(len(c.Body()))
	}
	// scopeChecked: action/resource above are the identical tests
	// cap.check would run, and the tenant test above is stricter
	// (an unbound cap fails a tenant-bound route here, while
	// cap.check alone would pass it). cap.check still re-verifies
	// expiry, revocation (fresh atomic/map read, so a concurrent
	// bump/deny after Verify is caught), amount/bytes ceilings
	// and the max_uses peek.
	if err := cap.check(capCheckReq{
		action: spec.Action, resource: resource,
		tenant: tenant, tenantSet: tenant != "",
		amount: amount, bytes: nbytes,
		now: now, nowSet: true, scopeChecked: true,
	}); err != nil {
		return 403, denyReason(err)
	}
	return 0, ""
}

// ---- Identity -> cap exchange ----

type exchangeConfig struct {
	cfg          *CapConfig
	skip         func(c Ctx) bool
	sink         SecurityEventSink
	header       string // response header to return the token in
	ttl          time.Duration
	manifestName string
	manifestSpec *CapSpec
	errorHandler func(c Ctx, err error) error
}

// ExchangeOption configures ExchangeIdentity.
type ExchangeOption func(*exchangeConfig)

func ExchangeSkip(fn func(c Ctx) bool) ExchangeOption {
	return func(e *exchangeConfig) { e.skip = fn }
}
func ExchangeSink(s SecurityEventSink) ExchangeOption {
	return func(e *exchangeConfig) { e.sink = s }
}

// ExchangeHeader returns the minted token in this response header
// (raw token value) so the client can present it on later requests.
// Default: no header; the cap is only stored in Ctx ext.
func ExchangeHeader(name string) ExchangeOption {
	return func(e *exchangeConfig) { e.header = name }
}

// ExchangeTTL sets expiry when the claims func leaves it zero.
func ExchangeTTL(d time.Duration) ExchangeOption {
	return func(e *exchangeConfig) { e.ttl = d }
}

// ExchangeManifest records the mintable spec in the manifest.
func ExchangeManifest(name string, spec CapSpec) ExchangeOption {
	return func(e *exchangeConfig) { e.manifestName, e.manifestSpec = name, &spec }
}
func ExchangeErrorHandler(fn func(c Ctx, err error) error) ExchangeOption {
	return func(e *exchangeConfig) { e.errorHandler = fn }
}

// ExchangeIdentity is the identity→cap exchange at the edge: run it
// after prior auth middleware (JWT/OIDC/API-key/mTLS/WebAuthn); fn maps
// the authenticated identity to cap claims, the cap is minted, stored
// at "kavach.cap"/"kavach.claims", and optionally returned in a header.
// Roles stop being consulted deep in the call stack from here on.
// A nil issuer resolves from SetDefaultCapConfig.
func ExchangeIdentity(issuer *CapIssuer, fn func(c Ctx) (CapClaims, error), opts ...ExchangeOption) Middleware {
	ec := &exchangeConfig{}
	for _, o := range opts {
		if o != nil {
			o(ec)
		}
	}
	if ec.manifestSpec != nil {
		registry := globalManifest
		if ec.cfg != nil {
			registry = ec.cfg.registry()
		}
		registry.record(ec.manifestName, *ec.manifestSpec)
	}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if ec.skip != nil && ec.skip(c) {
				return next(c)
			}
			fail := func(status int, msg string) error {
				err := Err(status, msg)
				if ec.errorHandler != nil {
					return ec.errorHandler(c, err)
				}
				return err
			}
			iss := issuer
			if iss == nil && ec.cfg != nil {
				iss, _ = ec.cfg.ResolveIssuer()
			}
			if iss == nil {
				if cfg := defaultCapConfig.Load(); cfg != nil {
					iss, _ = cfg.ResolveIssuer()
				}
			}
			if iss == nil {
				return fail(500, "capability issuer not configured")
			}
			claims, err := fn(c)
			if err != nil {
				sink := ec.sink
				if sink == nil {
					sink = iss.sink
				}
				if sink != nil {
					_ = sink.AppendSecurityEvent(SecurityEvent{
						Time: time.Now(), Kind: "cap.deny",
						Detail: map[string]string{"reason": "exchange_identity", "path": c.Path()},
					})
				}
				return fail(401, "unauthorized")
			}
			if claims.ExpiresAt.IsZero() && ec.ttl > 0 {
				claims.ExpiresAt = iss.clock().Add(ec.ttl)
			}
			cap, err := iss.Mint(claims)
			if err != nil {
				return fail(500, "capability mint failed")
			}
			c.SetExt(CapExtKey, cap)
			c.SetExt(CapClaimsExtKey, cap.claims)
			if ec.header != "" {
				c.Set(ec.header, cap.Token())
			}
			return next(c)
		}
	}
}

// ExchangeIdentity is cfg.ExchangeIdentity (issuer from cfg).
func (cfg *CapConfig) ExchangeIdentity(fn func(c Ctx) (CapClaims, error), opts ...ExchangeOption) Middleware {
	ec := &exchangeConfig{cfg: cfg}
	for _, o := range opts {
		if o != nil {
			o(ec)
		}
	}
	// Re-wrap through the package func with cfg preset.
	return ExchangeIdentity(nil, fn, func(e *exchangeConfig) { *e = *ec })
}

// CapClaimsFromSpec builds mint claims from a spec (exchange helper).
// RequirePoP cannot be satisfied from a spec alone: set PoPThumb from
// the authenticated key before minting.
func CapClaimsFromSpec(spec CapSpec, subject, tenant string, now time.Time) CapClaims {
	cl := CapClaims{
		Audience: spec.Audience, Tenant: tenant, Resource: spec.Resource,
		Action: spec.Action, MaxUses: spec.MaxUses, MaxBytes: spec.MaxBytes,
		MaxAmount: spec.MaxAmount, RatePerMin: spec.RatePerMin,
		Purpose: spec.Purpose, Subject: subject,
	}
	if cl.Tenant == "" {
		cl.Tenant = spec.Tenant
	}
	if spec.TTL > 0 {
		cl.ExpiresAt = now.Add(spec.TTL)
	}
	return cl
}

// ---- Manifest registry ----

type capManifestRegistry struct {
	mu      sync.Mutex
	entries map[string]CapSpec
}

var globalManifest = &capManifestRegistry{entries: map[string]CapSpec{}}

func (r *capManifestRegistry) record(name string, spec CapSpec) {
	if name == "" {
		return
	}
	r.mu.Lock()
	r.entries[name] = spec // last registration wins
	r.mu.Unlock()
}

func (r *capManifestRegistry) list() []ManifestEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ManifestEntry, 0, len(r.entries))
	for name, spec := range r.entries {
		out = append(out, entryFromSpec(name, spec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *capManifestRegistry) reset() {
	r.mu.Lock()
	r.entries = map[string]CapSpec{}
	r.mu.Unlock()
}

func (cfg *CapConfig) registry() *capManifestRegistry {
	cfg.mu.Lock()
	defer cfg.mu.Unlock()
	if cfg.manifest == nil {
		cfg.manifest = &capManifestRegistry{entries: map[string]CapSpec{}}
	}
	return cfg.manifest
}

// RecordManifest records a spec in the package-level manifest (Require
// does this automatically).
func RecordManifest(name string, spec CapSpec) error {
	if name == "" {
		return fmt.Errorf("%w: manifest name empty", ErrCapInvalid)
	}
	if err := validateSpec(spec); err != nil {
		return err
	}
	globalManifest.record(name, spec)
	return nil
}

// Manifest returns the package-level route authority manifest, sorted
// by name. JSON-export with ManifestJSON.
func Manifest() []ManifestEntry { return globalManifest.list() }

// ResetManifest clears the package-level manifest (tests, rebuilds).
func ResetManifest() { globalManifest.reset() }

// Manifest returns cfg's manifest (specs recorded via cfg.Require /
// cfg.ExchangeIdentity).
func (cfg *CapConfig) Manifest() []ManifestEntry { return cfg.registry().list() }

// RecordManifest records a spec in cfg's manifest.
func (cfg *CapConfig) RecordManifest(name string, spec CapSpec) error {
	if name == "" {
		return fmt.Errorf("%w: manifest name empty", ErrCapInvalid)
	}
	if err := validateSpec(spec); err != nil {
		return err
	}
	cfg.registry().record(name, spec)
	return nil
}

// ResetManifest clears cfg's manifest.
func (cfg *CapConfig) ResetManifest() { cfg.registry().reset() }

// ManifestEntry is one route's declared authority, JSON-exportable.
type ManifestEntry struct {
	Name       string `json:"name"`
	Action     string `json:"action,omitempty"`
	Resource   string `json:"resource,omitempty"`
	Tenant     string `json:"tenant,omitempty"`
	Audience   string `json:"audience,omitempty"`
	MaxUses    int    `json:"max_uses,omitempty"`
	MaxBytes   int64  `json:"max_bytes,omitempty"`
	MaxAmount  int64  `json:"max_amount,omitempty"`
	RatePerMin int    `json:"rate_per_min,omitempty"`
	TTL        string `json:"ttl,omitempty"` // Go duration, e.g. "5m"
	RequirePoP bool   `json:"require_pop,omitempty"`
	Purpose    string `json:"purpose,omitempty"`
}

// Spec converts the entry back to a CapSpec.
func (e ManifestEntry) Spec() CapSpec {
	var ttl time.Duration
	if e.TTL != "" {
		ttl, _ = time.ParseDuration(e.TTL)
	}
	return CapSpec{
		Action: e.Action, Resource: e.Resource, Tenant: e.Tenant,
		Audience: e.Audience, MaxUses: e.MaxUses, MaxBytes: e.MaxBytes,
		MaxAmount: e.MaxAmount, RatePerMin: e.RatePerMin, TTL: ttl,
		RequirePoP: e.RequirePoP, Purpose: e.Purpose,
	}
}

func entryFromSpec(name string, spec CapSpec) ManifestEntry {
	e := ManifestEntry{
		Name: name, Action: spec.Action, Resource: spec.Resource,
		Tenant: spec.Tenant, Audience: spec.Audience, MaxUses: spec.MaxUses,
		MaxBytes: spec.MaxBytes, MaxAmount: spec.MaxAmount,
		RatePerMin: spec.RatePerMin, RequirePoP: spec.RequirePoP,
		Purpose: spec.Purpose,
	}
	if spec.TTL > 0 {
		e.TTL = spec.TTL.String()
	}
	return e
}

// UnmarshalJSON accepts ttl as a duration string ("5m") or a number of
// seconds.
func (e *ManifestEntry) UnmarshalJSON(b []byte) error {
	type alias ManifestEntry
	aux := struct {
		*alias
		TTL json.RawMessage `json:"ttl"`
	}{alias: (*alias)(e)}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return err
	}
	e.TTL = ""
	if len(aux.TTL) > 0 && string(aux.TTL) != "null" {
		var s string
		if err := json.Unmarshal(aux.TTL, &s); err == nil {
			if _, err := time.ParseDuration(s); err != nil {
				return fmt.Errorf("manifest ttl %q: %w", s, err)
			}
			e.TTL = s
		} else {
			var secs float64
			if err := json.Unmarshal(aux.TTL, &secs); err != nil {
				return fmt.Errorf("manifest ttl must be duration string or seconds")
			}
			e.TTL = (time.Duration(secs * float64(time.Second))).String()
		}
	}
	return nil
}

// ManifestJSON exports the package-level manifest as JSON.
func ManifestJSON() ([]byte, error) { return json.MarshalIndent(Manifest(), "", "  ") }

// ManifestJSON exports cfg's manifest as JSON.
func (cfg *CapConfig) ManifestJSON() ([]byte, error) {
	return json.MarshalIndent(cfg.Manifest(), "", "  ")
}

// ParseManifestJSON parses a manifest export (bounded, strict fields).
func ParseManifestJSON(b []byte) ([]ManifestEntry, error) {
	if len(b) > 4<<20 {
		return nil, fmt.Errorf("%w: manifest too large", ErrCapInvalid)
	}
	var entries []ManifestEntry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, err
	}
	if _, err := indexManifest(entries); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := validateSpec(e.Spec()); err != nil {
			return nil, fmt.Errorf("manifest %q: %w", e.Name, err)
		}
	}
	return entries, nil
}

func indexManifest(entries []ManifestEntry) (map[string]ManifestEntry, error) {
	out := make(map[string]ManifestEntry, len(entries))
	for _, e := range entries {
		if e.Name == "" {
			return nil, fmt.Errorf("%w: manifest entry with empty name", ErrCapInvalid)
		}
		if _, dup := out[e.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate manifest entry %q", ErrCapInvalid, e.Name)
		}
		out[e.Name] = e
	}
	return out, nil
}

// ---- Manifest diff: widening detection ----

// Widening is one authority increase between two manifests.
type Widening struct {
	Name  string `json:"name"`
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

func (w Widening) String() string {
	return fmt.Sprintf("%s: %s %q -> %q", w.Name, w.Field, w.Old, w.New)
}

// DiffManifest returns every widening from old to new: a new entry, a
// broader action/resource, a dropped/changed tenant/audience/purpose
// binding, a higher or unlimited-ised limit, a longer or unlimited TTL,
// or RequirePoP dropped. Narrowing and removals are not widenings.
func DiffManifest(old, new []ManifestEntry) ([]Widening, error) {
	oldIdx, err := indexManifest(old)
	if err != nil {
		return nil, err
	}
	newIdx, err := indexManifest(new)
	if err != nil {
		return nil, err
	}
	var out []Widening
	names := make([]string, 0, len(newIdx))
	for name := range newIdx {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ne := newIdx[name]
		oe, existed := oldIdx[name]
		if !existed {
			out = append(out, Widening{Name: name, Field: "route", Old: "", New: name})
			continue
		}
		os_, ns := oe.Spec(), ne.Spec()
		add := func(field, o, n string) {
			out = append(out, Widening{Name: name, Field: field, Old: o, New: n})
		}
		if ns.Action != os_.Action && !actionSubset(ns.Action, os_.Action) {
			add("action", os_.Action, ns.Action)
		}
		if ns.Resource != os_.Resource && !resourceSubset(maskParams(ns.Resource), maskParams(os_.Resource)) {
			add("resource", os_.Resource, ns.Resource)
		}
		if os_.Tenant != "" && ns.Tenant != os_.Tenant {
			add("tenant", os_.Tenant, ns.Tenant)
		}
		if os_.Audience != "" && ns.Audience != os_.Audience {
			add("audience", os_.Audience, ns.Audience)
		}
		if os_.Purpose != "" && ns.Purpose != os_.Purpose {
			add("purpose", os_.Purpose, ns.Purpose)
		}
		limit := func(field string, o, n int64) {
			if o > 0 && (n == 0 || n > o) {
				add(field, limitString(o), limitString(n))
			}
		}
		limit("max_uses", int64(os_.MaxUses), int64(ns.MaxUses))
		limit("max_bytes", os_.MaxBytes, ns.MaxBytes)
		limit("max_amount", os_.MaxAmount, ns.MaxAmount)
		limit("rate_per_min", int64(os_.RatePerMin), int64(ns.RatePerMin))
		if os_.TTL > 0 && (ns.TTL == 0 || ns.TTL > os_.TTL) {
			add("ttl", os_.TTL.String(), ttlString(ns.TTL))
		}
		if os_.RequirePoP && !ns.RequirePoP {
			add("require_pop", "true", "false")
		}
	}
	return out, nil
}

func limitString(v int64) string {
	if v == 0 {
		return "unlimited"
	}
	return strconv.FormatInt(v, 10)
}

func ttlString(d time.Duration) string {
	if d == 0 {
		return "unlimited"
	}
	return d.String()
}

// CheckManifest fails (ErrManifestWidening) when new widens old — the
// CI gate. Signed approval of a widening is a process decision outside
// this function: update the baseline manifest in the same change.
func CheckManifest(old, new []ManifestEntry) error {
	widenings, err := DiffManifest(old, new)
	if err != nil {
		return err
	}
	if len(widenings) == 0 {
		return nil
	}
	parts := make([]string, len(widenings))
	for i, w := range widenings {
		parts[i] = w.String()
	}
	return fmt.Errorf("%w: %s", ErrManifestWidening, strings.Join(parts, "; "))
}

// ManifestBCL renders entries in the human-authored BCL form (JSON is
// the wire form; BCL is for review). Rendering only — parsing BCL
// manifests is the BCL package's job, not duplicated here.
func ManifestBCL(entries []ManifestEntry) string {
	sorted := append([]ManifestEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	for _, e := range sorted {
		fmt.Fprintf(&b, "route %s {\n  require cap {", strconv.Quote(e.Name))
		field := func(name, val string) {
			if val != "" {
				fmt.Fprintf(&b, " %s = %s", name, strconv.Quote(val))
			}
		}
		num := func(name string, val int64) {
			if val != 0 {
				fmt.Fprintf(&b, " %s = %d", name, val)
			}
		}
		field("action", e.Action)
		field("resource", e.Resource)
		field("tenant", e.Tenant)
		field("audience", e.Audience)
		num("max_uses", int64(e.MaxUses))
		num("max_bytes", e.MaxBytes)
		num("max_amount", e.MaxAmount)
		num("rate_per_min", int64(e.RatePerMin))
		field("ttl", e.TTL)
		if e.RequirePoP {
			b.WriteString(" pop = true")
		}
		field("purpose", e.Purpose)
		b.WriteString(" }\n}\n")
	}
	return b.String()
}

// ManifestBCL renders cfg's manifest in BCL form.
func (cfg *CapConfig) ManifestBCL() string { return ManifestBCL(cfg.Manifest()) }
