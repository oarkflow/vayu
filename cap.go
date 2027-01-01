package vayu

// Kavach Cap (P1): attenuated object capabilities.
//
// A Cap is minted by a CapIssuer (HMAC-SHA256 macaroon-style caveat chain
// for first-party delegation, or Ed25519 public-key caveat chain for
// cross-service delegation where the verifier must not hold minting
// secrets). Any holder may attenuate offline; caveats are a closed typed
// set and folding a caveat chain only ever narrows authority — a widening
// caveat is rejected by Cap.Attenuate and again by CapIssuer.Verify, so a
// holder who hand-crafts a widening block gains nothing.
//
// Lean path: nothing here runs unless a route opts in via Require /
// ExchangeIdentity or a handler mints/checks a Cap.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cap errors. Callers should match with errors.Is; messages never contain
// token material.
var (
	ErrCapInvalid       = errors.New("vayu: invalid capability")
	ErrCapSignature     = errors.New("vayu: capability signature verification failed")
	ErrCapExpired       = errors.New("vayu: capability expired")
	ErrCapNotYetValid   = errors.New("vayu: capability not yet valid")
	ErrCapRevoked       = errors.New("vayu: capability revoked")
	ErrCapWidening      = errors.New("vayu: caveat would widen capability")
	ErrCapScope         = errors.New("vayu: capability does not cover requested scope")
	ErrCapExhausted     = errors.New("vayu: capability max_uses exhausted")
	ErrCapRate          = errors.New("vayu: capability rate limit exceeded")
	ErrCapCanary        = errors.New("vayu: canary capability presented")
	ErrCapNoIssuer      = errors.New("vayu: no capability issuer configured")
	ErrCapVerifyOnly    = errors.New("vayu: capability issuer is verify-only")
	ErrCapNoDelegation  = errors.New("vayu: capability carries no delegation key; cannot attenuate")
	ErrCapRegistryFull  = errors.New("vayu: capability use registry full")
	ErrCapDenylistFull  = errors.New("vayu: capability denylist full")
	ErrManifestWidening = errors.New("vayu: manifest widening")
)

// Ext keys under which Require / ExchangeIdentity store the verified cap.
const (
	CapExtKey       = "kavach.cap"
	CapClaimsExtKey = "kavach.claims"
)

// Defaults applied when the corresponding config field is zero.
const (
	defaultCapMaxTokenBytes = 8192
	defaultCapMaxCaveats    = 64
	defaultCapStringBytes   = 512
	defaultCapDenylistCap   = 10000
	defaultCapUseRegistry   = 100000
	defaultCapTTL           = 15 * time.Minute
	defaultCapMaxTTL        = 24 * time.Hour
	defaultCanaryTTL        = 365 * 24 * time.Hour
	minHMACKeyBytes         = 32
)

// capUseCounter is the shared lineage budget for in-process caps: a cap
// and every cap attenuated from it in this process share one counter, so
// total uses across the lineage never exceed any presented cap's
// max_uses. Wire tokens presented to Require are counted separately in
// the issuer's bounded use registry (see CapIssuer.Verify); the same
// lineage spent through both paths is therefore counted once per path —
// a documented limitation, mitigated by short TTLs and max_uses=1.
type capUseCounter struct {
	n           atomic.Int64
	mu          sync.Mutex
	windowStart time.Time
	windowCount int
}

// Caveat is one closed, typed narrowing step. The zero value is invalid;
// construct caveats only with the CaveatXxx constructors. There is
// deliberately no caveat for ID, epoch or the canary flag: those are
// root-only and cannot be altered by a holder.
type Caveat struct {
	kind caveatKind
	s    string
	i    int64
	t    time.Time
	d    time.Duration // expires-in, resolved at Attenuate time
}

type caveatKind uint8

const (
	cavID caveatKind = iota + 1
	cavAudience
	cavTenant
	cavResource
	cavAction
	cavExpiresAt
	cavNotBefore
	cavMaxUses
	cavMaxBytes
	cavMaxAmount
	cavRatePerMin
	cavSourcePin
	cavPoPThumb
	cavPurpose
	cavEpoch
	cavSubject
	cavCanary
)

func (k caveatKind) name() string {
	switch k {
	case cavID:
		return "id"
	case cavAudience:
		return "aud"
	case cavTenant:
		return "tenant"
	case cavResource:
		return "resource"
	case cavAction:
		return "action"
	case cavExpiresAt:
		return "exp"
	case cavNotBefore:
		return "nbf"
	case cavMaxUses:
		return "max_uses"
	case cavMaxBytes:
		return "max_bytes"
	case cavMaxAmount:
		return "max_amount"
	case cavRatePerMin:
		return "rate"
	case cavSourcePin:
		return "src"
	case cavPoPThumb:
		return "pop"
	case cavPurpose:
		return "purpose"
	case cavEpoch:
		return "epoch"
	case cavSubject:
		return "subject"
	case cavCanary:
		return "canary"
	}
	return "unknown"
}

// Caveat constructors. Empty/invalid values are rejected by Attenuate.
func CaveatAudience(v string) Caveat { return Caveat{kind: cavAudience, s: v} }
func CaveatTenant(v string) Caveat   { return Caveat{kind: cavTenant, s: v} }
func CaveatResource(v string) Caveat { return Caveat{kind: cavResource, s: v} }
func CaveatAction(v string) Caveat   { return Caveat{kind: cavAction, s: v} }
func CaveatExpiresAt(t time.Time) Caveat {
	return Caveat{kind: cavExpiresAt, t: t}
}
func CaveatExpiresIn(d time.Duration) Caveat {
	return Caveat{kind: cavExpiresAt, d: d}
}
func CaveatNotBefore(t time.Time) Caveat { return Caveat{kind: cavNotBefore, t: t} }
func CaveatMaxUses(n int) Caveat         { return Caveat{kind: cavMaxUses, i: int64(n)} }
func CaveatMaxBytes(n int64) Caveat      { return Caveat{kind: cavMaxBytes, i: n} }
func CaveatMaxAmount(n int64) Caveat     { return Caveat{kind: cavMaxAmount, i: n} }
func CaveatRatePerMin(n int) Caveat      { return Caveat{kind: cavRatePerMin, i: int64(n)} }
func CaveatSourcePin(v string) Caveat    { return Caveat{kind: cavSourcePin, s: v} }
func CaveatPoPThumb(v string) Caveat     { return Caveat{kind: cavPoPThumb, s: v} }
func CaveatPurpose(v string) Caveat      { return Caveat{kind: cavPurpose, s: v} }
func CaveatSubject(v string) Caveat      { return Caveat{kind: cavSubject, s: v} }

// CapIssuer mints and verifies Caps. Construct with NewHMACCapIssuer,
// NewEd25519CapIssuer or NewEd25519CapVerifier. Safe for concurrent use.
type CapIssuer struct {
	mode  capMode
	keyID string

	hmacKey  []byte            // current minting key (hmac mode)
	hmacKeys map[string][]byte // keyID -> key, incl. previous (verify)
	// Precomputed HMAC ipad/opad SHA-256 midstates for the current
	// key (hmacPads) and each previous key (hmacKeyPads). Key-
	// equivalent material: process-local only, never persisted or
	// logged. Root verify/mint clones a midstate instead of
	// re-compressing both pad blocks per request.
	hmacPads    hmacPadState
	hmacKeyPads map[string]hmacPadState
	edPriv      ed25519.PrivateKey
	edPub       ed25519.PublicKey            // current pub (verify fast path)
	edPubs      map[string]ed25519.PublicKey // keyID -> pub, incl. previous

	sink         SecurityEventSink
	sinkRequired bool
	now          func() time.Time

	maxTokenBytes  int
	maxCaveats     int
	defaultTTL     time.Duration
	maxTTL         time.Duration // <0 disables the TTL ceiling
	canaryTTL      time.Duration
	denylistCap    int
	useRegistryCap int

	// mu guards epochs/deny/usesReg. Verify's revocation check has a
	// lock-free fast path (below) for the common no-revocation case;
	// readers that miss it take mu.RLock so parallel Requires do not
	// serialize against each other, only against writers.
	mu      sync.RWMutex
	epochs  map[string]uint64 // "" = global, else tenant
	deny    map[string]time.Time
	usesReg map[string]*capUseEntry

	// Revocation fast-path mirrors, updated under mu before
	// BumpEpoch/Revoke return: a Verify that observes
	// denyCount==0 && !hasTenantEpoch && claims.Epoch>=globalEpoch
	// is serialized before any revocation that has returned, which
	// is exactly what taking mu would conclude. Any tenant epoch
	// bump or denylist entry permanently disables the fast path
	// (until process restart), falling back to the locked check.
	globalEpoch    atomic.Uint64
	hasTenantEpoch atomic.Bool
	denyCount      atomic.Int64
}

type capMode uint8

const (
	capModeHMAC capMode = iota + 1
	capModeEd25519
)

type capUseEntry struct {
	uses        atomic.Int64
	exp         time.Time
	mu          sync.Mutex
	windowStart time.Time
	windowCount int
}

// CapIssuerOption configures a CapIssuer (config struct + optional
// config functions, per Vayu convention).
type CapIssuerOption func(*CapIssuer)

// IssuerKeyID sets the key identifier stamped into tokens. Defaults to a
// fingerprint of the key. Set it explicitly before rotating keys so
// previous-key verification can select by keyID.
func IssuerKeyID(id string) CapIssuerOption {
	return func(i *CapIssuer) { i.keyID = id }
}

// IssuerSink sets the security-event sink (cap.mint, canary.present,
// cap.revoke, cap.epoch_bump; Require adds cap.deny).
func IssuerSink(s SecurityEventSink) CapIssuerOption {
	return func(i *CapIssuer) { i.sink = s }
}

// IssuerSinkRequired makes mint/canary/revoke fail closed when the sink
// errors. Default false: sink errors are ignored on those paths (denies
// still deny). Enable when the ledger is the audit of record.
func IssuerSinkRequired(v bool) CapIssuerOption {
	return func(i *CapIssuer) { i.sinkRequired = v }
}

// IssuerClock overrides the clock (tests).
func IssuerClock(now func() time.Time) CapIssuerOption {
	return func(i *CapIssuer) { i.now = now }
}

// IssuerLimits bounds token parsing: max token bytes and max total
// caveats across the chain. Zero keeps the default.
func IssuerLimits(maxTokenBytes, maxCaveats int) CapIssuerOption {
	return func(i *CapIssuer) {
		if maxTokenBytes > 0 {
			i.maxTokenBytes = maxTokenBytes
		}
		if maxCaveats > 0 {
			i.maxCaveats = maxCaveats
		}
	}
}

// IssuerTTL sets the default TTL applied when Mint claims carry no
// expiry, and the maximum TTL Mint accepts (negative maxTTL disables
// the ceiling; canary caps are exempt).
func IssuerTTL(defaultTTL, maxTTL time.Duration) CapIssuerOption {
	return func(i *CapIssuer) {
		if defaultTTL != 0 {
			i.defaultTTL = defaultTTL
		}
		if maxTTL != 0 {
			i.maxTTL = maxTTL
		}
	}
}

// IssuerRegistryCaps bounds the denylist and the wire-token use
// registry. Both fail closed when full rather than evicting live
// entries. Zero keeps the default.
func IssuerRegistryCaps(denylist, useRegistry int) CapIssuerOption {
	return func(i *CapIssuer) {
		if denylist > 0 {
			i.denylistCap = denylist
		}
		if useRegistry > 0 {
			i.useRegistryCap = useRegistry
		}
	}
}

// IssuerPreviousHMACKey registers a previous HMAC key for verification
// during rotation. Minting always uses the current key.
func IssuerPreviousHMACKey(keyID string, key []byte) CapIssuerOption {
	return func(i *CapIssuer) {
		if i.hmacKeys == nil {
			i.hmacKeys = map[string][]byte{}
		}
		i.hmacKeys[keyID] = append([]byte(nil), key...)
	}
}

// IssuerPreviousEd25519Key registers a previous Ed25519 public key for
// verification during rotation.
func IssuerPreviousEd25519Key(keyID string, pub ed25519.PublicKey) CapIssuerOption {
	return func(i *CapIssuer) {
		if i.edPubs == nil {
			i.edPubs = map[string]ed25519.PublicKey{}
		}
		i.edPubs[keyID] = append(ed25519.PublicKey(nil), pub...)
	}
}

func newCapIssuer(mode capMode, opts []CapIssuerOption) *CapIssuer {
	iss := &CapIssuer{
		mode:           mode,
		now:            time.Now,
		maxTokenBytes:  defaultCapMaxTokenBytes,
		maxCaveats:     defaultCapMaxCaveats,
		defaultTTL:     defaultCapTTL,
		maxTTL:         defaultCapMaxTTL,
		canaryTTL:      defaultCanaryTTL,
		denylistCap:    defaultCapDenylistCap,
		useRegistryCap: defaultCapUseRegistry,
		epochs:         map[string]uint64{},
		deny:           map[string]time.Time{},
		usesReg:        map[string]*capUseEntry{},
	}
	for _, o := range opts {
		if o != nil {
			o(iss)
		}
	}
	if iss.now == nil {
		iss.now = time.Now
	}
	return iss
}

// NewHMACCapIssuer creates a macaroon-style issuer. The key must be at
// least 32 bytes of real randomness; every verifier holding it can also
// mint, so use Ed25519 when verifiers are less trusted than the issuer.
func NewHMACCapIssuer(key []byte, opts ...CapIssuerOption) (*CapIssuer, error) {
	if len(key) < minHMACKeyBytes {
		return nil, fmt.Errorf("%w: HMAC key must be at least %d bytes", ErrCapInvalid, minHMACKeyBytes)
	}
	iss := newCapIssuer(capModeHMAC, opts)
	iss.hmacKey = append([]byte(nil), key...)
	if iss.keyID == "" {
		iss.keyID = capKeyFingerprint(key)
	}
	if iss.hmacKeys == nil {
		iss.hmacKeys = map[string][]byte{}
	}
	iss.hmacKeys[iss.keyID] = iss.hmacKey
	iss.hmacPads = newHMACPadState(iss.hmacKey)
	iss.hmacKeyPads = make(map[string]hmacPadState, len(iss.hmacKeys))
	for id, k := range iss.hmacKeys {
		iss.hmacKeyPads[id] = newHMACPadState(k)
	}
	return iss, nil
}

// NewEd25519CapIssuer creates a public-key issuer that can mint.
func NewEd25519CapIssuer(priv ed25519.PrivateKey, opts ...CapIssuerOption) (*CapIssuer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: Ed25519 private key must be %d bytes", ErrCapInvalid, ed25519.PrivateKeySize)
	}
	iss := newCapIssuer(capModeEd25519, opts)
	iss.edPriv = append(ed25519.PrivateKey(nil), priv...)
	pub := priv.Public().(ed25519.PublicKey)
	if iss.keyID == "" {
		iss.keyID = capKeyFingerprint(pub)
	}
	if iss.edPubs == nil {
		iss.edPubs = map[string]ed25519.PublicKey{}
	}
	iss.edPubs[iss.keyID] = pub
	iss.edPub = pub
	return iss, nil
}

// NewEd25519CapVerifier creates a verify-only issuer: it can Verify and
// serve Require, and holders can still attenuate caps that carry a
// delegation key, but it cannot Mint.
func NewEd25519CapVerifier(pub ed25519.PublicKey, opts ...CapIssuerOption) (*CapIssuer, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 public key must be %d bytes", ErrCapInvalid, ed25519.PublicKeySize)
	}
	iss := newCapIssuer(capModeEd25519, opts)
	if iss.keyID == "" {
		iss.keyID = capKeyFingerprint(pub)
	}
	if iss.edPubs == nil {
		iss.edPubs = map[string]ed25519.PublicKey{}
	}
	iss.edPubs[iss.keyID] = append(ed25519.PublicKey(nil), pub...)
	iss.edPub = iss.edPubs[iss.keyID]
	return iss, nil
}

// KeyID returns the issuer's current key identifier.
func (iss *CapIssuer) KeyID() string { return iss.keyID }

// PublicKey returns the Ed25519 public key in Ed25519 mode, else nil.
func (iss *CapIssuer) PublicKey() ed25519.PublicKey {
	if iss.mode != capModeEd25519 {
		return nil
	}
	return iss.edPubs[iss.keyID]
}

func capKeyFingerprint(key []byte) string {
	h := sha256.Sum256(key)
	return base64.RawURLEncoding.EncodeToString(h[:9])
}

func (iss *CapIssuer) clock() time.Time {
	if iss != nil && iss.now != nil {
		return iss.now()
	}
	return time.Now()
}

func (iss *CapIssuer) emit(ev SecurityEvent) error {
	if iss == nil || iss.sink == nil {
		return nil
	}
	if ev.Time.IsZero() {
		ev.Time = iss.clock()
	}
	err := iss.sink.AppendSecurityEvent(ev)
	if err != nil && iss.sinkRequired {
		return err
	}
	return nil
}

// ---- epoch revocation + denylist ----

// BumpEpoch invalidates every cap minted before the bump for the given
// scope: a tenant name, or "" / "*" / the issuer keyID / "key:<id>" for
// all caps from this issuer. Returns the new epoch. This is the O(1)
// generation kill; per-token revocation is Revoke.
func (iss *CapIssuer) BumpEpoch(tenantOrKey string) uint64 {
	scope := tenantOrKey
	if scope == "*" || scope == iss.keyID || strings.HasPrefix(scope, "key:") {
		scope = ""
	}
	iss.mu.Lock()
	iss.epochs[scope]++
	epoch := iss.epochs[scope]
	if scope == "" {
		iss.globalEpoch.Store(epoch)
	} else {
		iss.hasTenantEpoch.Store(true)
	}
	iss.mu.Unlock()
	_ = iss.emit(SecurityEvent{
		Kind:   "cap.epoch_bump",
		Tenant: scope,
		Detail: map[string]string{"scope": scope, "epoch": fmt.Sprint(epoch), "key_id": iss.keyID},
	})
	return epoch
}

// Epoch returns the current epoch for a tenant (max of global and
// tenant epochs).
func (iss *CapIssuer) Epoch(tenant string) uint64 {
	iss.mu.RLock()
	defer iss.mu.RUnlock()
	return max(iss.epochs[""], iss.epochs[tenant])
}

// Revoke denylists one token ID until the given time (use the cap's
// expiry). The denylist is bounded: when full of live entries Revoke
// returns ErrCapDenylistFull instead of silently evicting.
func (iss *CapIssuer) Revoke(id string, until time.Time) error {
	if id == "" {
		return fmt.Errorf("%w: empty token id", ErrCapInvalid)
	}
	now := iss.clock()
	iss.mu.Lock()
	if _, ok := iss.deny[id]; !ok && len(iss.deny) >= iss.denylistCap {
		for k, exp := range iss.deny {
			if !exp.After(now) {
				delete(iss.deny, k)
			}
		}
		if len(iss.deny) >= iss.denylistCap {
			iss.mu.Unlock()
			return ErrCapDenylistFull
		}
	}
	iss.deny[id] = until
	iss.denyCount.Store(int64(len(iss.deny)))
	iss.mu.Unlock()
	return iss.emit(SecurityEvent{
		Kind:   "cap.revoke",
		Detail: map[string]string{"id": id, "key_id": iss.keyID},
	})
}

// RevokeCap denylists cap's ID until its expiry.
func (iss *CapIssuer) RevokeCap(cap Cap) error {
	return iss.Revoke(cap.claims.ID, cap.claims.ExpiresAt)
}

func (iss *CapIssuer) checkRevoked(claims CapClaims) error {
	return iss.checkRevokedAt(claims, iss.clock())
}

// checkRevokedAt is checkRevoked against a caller-supplied now, so one
// Verify/Require/Check reads the clock once. The lock-free fast path
// (no denylist entries, no tenant epoch ever bumped) only needs the
// global epoch mirror; see the field comment for the ordering proof.
func (iss *CapIssuer) checkRevokedAt(claims CapClaims, now time.Time) error {
	if iss.denyCount.Load() == 0 && !iss.hasTenantEpoch.Load() {
		if epoch := iss.globalEpoch.Load(); claims.Epoch < epoch {
			return fmt.Errorf("%w: epoch %d < current %d", ErrCapRevoked, claims.Epoch, epoch)
		}
		return nil
	}
	iss.mu.RLock()
	epoch := max(iss.epochs[""], iss.epochs[claims.Tenant])
	until, denied := iss.deny[claims.ID]
	iss.mu.RUnlock()
	if claims.Epoch < epoch {
		return fmt.Errorf("%w: epoch %d < current %d", ErrCapRevoked, claims.Epoch, epoch)
	}
	if denied && until.After(now) {
		return fmt.Errorf("%w: token denylisted", ErrCapRevoked)
	}
	return nil
}

// ---- claims validation + narrowing ----

func validCapString(s string) bool {
	if len(s) > defaultCapStringBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// validCapBytes is validCapString over raw wire bytes, so the parser
// validates without a []byte->string copy per caveat. Keep the two
// predicates identical.
func validCapBytes(b []byte) bool {
	if len(b) > defaultCapStringBytes {
		return false
	}
	// SWAR scan: 8 bytes per step. hasless(w,0x20) detects a byte
	// below 0x20; haszero(w^0x7f..) detects DEL. Pinned against
	// validCapString by TestCapValidBytesMatchesString.
	for len(b) >= 8 {
		w := binary.LittleEndian.Uint64(b)
		if (w-0x2020202020202020)&^w&0x8080808080808080 != 0 {
			return false
		}
		x := w ^ 0x7f7f7f7f7f7f7f7f
		if (x-0x0101010101010101)&^x&0x8080808080808080 != 0 {
			return false
		}
		b = b[8:]
	}
	for _, c := range b {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// validResourcePattern: "", "*", an exact resource without '*', or a
// prefix ending in "/*" with no other '*'.
func validResourcePattern(s string) bool {
	if !validCapString(s) {
		return false
	}
	if s == "" || s == "*" {
		return true
	}
	if strings.HasSuffix(s, "/*") {
		return !strings.Contains(s[:len(s)-2], "*") && len(s) > 2
	}
	return !strings.Contains(s, "*")
}

// validActionPattern: "", "*", an exact action without '*', or a prefix
// ending in ":*".
func validActionPattern(s string) bool {
	if !validCapString(s) {
		return false
	}
	if s == "" || s == "*" {
		return true
	}
	if strings.HasSuffix(s, ":*") {
		return !strings.Contains(s[:len(s)-2], "*") && len(s) > 2
	}
	return !strings.Contains(s, "*")
}

// Wire variants of the pattern checks: the token parser already
// enforced validCapString-equivalent byte rules, so only the
// pattern shape remains. Keep shape rules identical to the
// non-wire versions.
func validResourcePatternWire(s string) bool {
	if s == "" || s == "*" {
		return true
	}
	if strings.HasSuffix(s, "/*") {
		return !strings.Contains(s[:len(s)-2], "*") && len(s) > 2
	}
	return !strings.Contains(s, "*")
}

func validActionPatternWire(s string) bool {
	if s == "" || s == "*" {
		return true
	}
	if strings.HasSuffix(s, ":*") {
		return !strings.Contains(s[:len(s)-2], "*") && len(s) > 2
	}
	return !strings.Contains(s, "*")
}

func validateClaims(c CapClaims) error {
	// Unrolled: a []struct literal here allocated on every Verify.
	if !validCapString(c.ID) {
		return fmt.Errorf("%w: %s invalid or too long", ErrCapInvalid, "id")
	}
	if !validCapString(c.Audience) {
		return fmt.Errorf("%w: %s invalid or too long", ErrCapInvalid, "aud")
	}
	if !validCapString(c.Tenant) {
		return fmt.Errorf("%w: %s invalid or too long", ErrCapInvalid, "tenant")
	}
	if !validCapString(c.SourcePin) {
		return fmt.Errorf("%w: %s invalid or too long", ErrCapInvalid, "src")
	}
	if !validCapString(c.PoPThumb) {
		return fmt.Errorf("%w: %s invalid or too long", ErrCapInvalid, "pop")
	}
	if !validCapString(c.Purpose) {
		return fmt.Errorf("%w: %s invalid or too long", ErrCapInvalid, "purpose")
	}
	if !validCapString(c.Subject) {
		return fmt.Errorf("%w: %s invalid or too long", ErrCapInvalid, "subject")
	}
	if !validResourcePattern(c.Resource) {
		return fmt.Errorf("%w: resource %q must be exact, prefix/* or *", ErrCapInvalid, c.Resource)
	}
	if !validActionPattern(c.Action) {
		return fmt.Errorf("%w: action %q must be exact, prefix:* or *", ErrCapInvalid, c.Action)
	}
	if c.MaxUses < 0 || c.MaxBytes < 0 || c.MaxAmount < 0 || c.RatePerMin < 0 {
		return fmt.Errorf("%w: negative limit", ErrCapInvalid)
	}
	if !c.NotBefore.IsZero() && !c.ExpiresAt.IsZero() && !c.ExpiresAt.After(c.NotBefore) {
		return fmt.Errorf("%w: exp must be after nbf", ErrCapInvalid)
	}
	if c.SourcePin != "" && !validSourcePin(c.SourcePin) {
		return fmt.Errorf("%w: src %q must be an IP or CIDR", ErrCapInvalid, c.SourcePin)
	}
	return nil
}

func validSourcePin(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func sourcePinMatches(pin, remoteIP string) bool {
	if pin == "" {
		return true
	}
	addr, err := netip.ParseAddr(remoteIP)
	if err != nil {
		return false
	}
	if p, err := netip.ParsePrefix(pin); err == nil {
		return p.Contains(addr)
	}
	pinAddr, err := netip.ParseAddr(pin)
	return err == nil && pinAddr == addr
}

// actionSubset reports whether child authority is within parent.
// Parent "" or "*" is unrestricted. Child must be non-empty.
func actionSubset(child, parent string) bool {
	if child == parent && child != "" {
		return true
	}
	if parent == "" || parent == "*" {
		return child != ""
	}
	if child == "" || child == "*" {
		return false
	}
	if strings.HasSuffix(parent, ":*") {
		prefix := parent[:len(parent)-1] // "invoice:"
		return strings.HasPrefix(child, prefix) && len(child) > len(prefix)
	}
	return child == parent
}

// resourceSubset reports whether child is within parent. Parent "" or
// "*" is unrestricted; parent "a/*" covers "a/..." exacts and narrower
// prefixes. Child must be non-empty.
func resourceSubset(child, parent string) bool {
	if child == parent && child != "" {
		return true
	}
	if parent == "" || parent == "*" {
		return child != ""
	}
	if child == "" || child == "*" {
		return false
	}
	if strings.HasSuffix(parent, "/*") {
		prefix := parent[:len(parent)-1] // "a/"
		return strings.HasPrefix(child, prefix) && len(child) > len(prefix)
	}
	return child == parent
}

func narrowString(cur, next, name string) (string, error) {
	if next == "" || !validCapString(next) {
		return "", fmt.Errorf("%w: %s caveat empty or invalid", ErrCapInvalid, name)
	}
	if cur != "" && cur != next {
		return "", fmt.Errorf("%w: %s %q -> %q", ErrCapWidening, name, cur, next)
	}
	return next, nil
}

func narrowLimit(cur, next int64, name string) (int64, error) {
	if next < 0 {
		return 0, fmt.Errorf("%w: %s negative", ErrCapInvalid, name)
	}
	if cur > 0 && (next == 0 || next > cur) {
		return 0, fmt.Errorf("%w: %s %d -> %d", ErrCapWidening, name, cur, next)
	}
	return next, nil
}

// applyCaveat folds one attenuation caveat into claims, rejecting any
// widening. This is the single narrowing rule set used by both
// Attenuate (local) and Verify (wire), so they cannot drift.
func applyCaveat(claims *CapClaims, cav Caveat, now time.Time) error {
	var err error
	switch cav.kind {
	case cavAudience:
		claims.Audience, err = narrowString(claims.Audience, cav.s, "aud")
	case cavTenant:
		claims.Tenant, err = narrowString(claims.Tenant, cav.s, "tenant")
	case cavSubject:
		claims.Subject, err = narrowString(claims.Subject, cav.s, "subject")
	case cavPurpose:
		claims.Purpose, err = narrowString(claims.Purpose, cav.s, "purpose")
	case cavSourcePin:
		if !validSourcePin(cav.s) {
			return fmt.Errorf("%w: src %q must be an IP or CIDR", ErrCapInvalid, cav.s)
		}
		claims.SourcePin, err = narrowString(claims.SourcePin, cav.s, "src")
	case cavPoPThumb:
		claims.PoPThumb, err = narrowString(claims.PoPThumb, cav.s, "pop")
	case cavAction:
		if !validActionPattern(cav.s) || cav.s == "" {
			return fmt.Errorf("%w: action caveat invalid", ErrCapInvalid)
		}
		if !actionSubset(cav.s, claims.Action) {
			return fmt.Errorf("%w: action %q -> %q", ErrCapWidening, claims.Action, cav.s)
		}
		claims.Action = cav.s
	case cavResource:
		if !validResourcePattern(cav.s) || cav.s == "" {
			return fmt.Errorf("%w: resource caveat invalid", ErrCapInvalid)
		}
		if !resourceSubset(cav.s, claims.Resource) {
			return fmt.Errorf("%w: resource %q -> %q", ErrCapWidening, claims.Resource, cav.s)
		}
		claims.Resource = cav.s
	case cavExpiresAt:
		exp := cav.t
		if cav.d != 0 {
			exp = now.Add(cav.d)
		}
		if exp.IsZero() {
			return fmt.Errorf("%w: exp caveat empty", ErrCapInvalid)
		}
		if !claims.ExpiresAt.IsZero() && exp.After(claims.ExpiresAt) {
			return fmt.Errorf("%w: exp %s -> %s", ErrCapWidening, claims.ExpiresAt, exp)
		}
		claims.ExpiresAt = exp
	case cavNotBefore:
		if cav.t.IsZero() {
			return fmt.Errorf("%w: nbf caveat empty", ErrCapInvalid)
		}
		if !claims.NotBefore.IsZero() && cav.t.Before(claims.NotBefore) {
			return fmt.Errorf("%w: nbf %s -> %s", ErrCapWidening, claims.NotBefore, cav.t)
		}
		claims.NotBefore = cav.t
	case cavMaxUses:
		var v int64
		if v, err = narrowLimit(int64(claims.MaxUses), cav.i, "max_uses"); err == nil {
			claims.MaxUses = int(v)
		}
	case cavMaxBytes:
		claims.MaxBytes, err = narrowLimit(claims.MaxBytes, cav.i, "max_bytes")
	case cavMaxAmount:
		claims.MaxAmount, err = narrowLimit(claims.MaxAmount, cav.i, "max_amount")
	case cavRatePerMin:
		var v int64
		if v, err = narrowLimit(int64(claims.RatePerMin), cav.i, "rate"); err == nil {
			claims.RatePerMin = int(v)
		}
	case cavID, cavEpoch, cavCanary:
		return fmt.Errorf("%w: %s is root-only and cannot be caveated", ErrCapWidening, cav.kind.name())
	default:
		return fmt.Errorf("%w: unknown caveat kind %d", ErrCapInvalid, cav.kind)
	}
	return err
}

// ---- Cap accessors + Check/Consume ----

// Claims returns the effective (post-attenuation) authority.
func (cap Cap) Claims() CapClaims { return cap.claims }

// Token returns the wire presentation form. For Ed25519 caps this
// strips the delegation-key segment: the presented token can be
// verified but not attenuated. The zero Cap returns "".
func (cap Cap) Token() string {
	if i := strings.LastIndexByte(cap.token, '.'); i > 0 && strings.HasPrefix(cap.token, capPrefixEd) {
		// vc1e.<payload>[.<seed>] — presentation form drops the seed.
		rest := cap.token[len(capPrefixEd):]
		if j := strings.IndexByte(rest, '.'); j >= 0 {
			return capPrefixEd + rest[:j]
		}
		_ = i
	}
	return cap.token
}

// String returns Token(); a Cap never prints claims or key material.
func (cap Cap) String() string { return cap.Token() }

// IsCanary reports whether this is a canary cap. Presenting one (Check,
// Consume, Verify, Require) fires canary.present and denies.
func (cap Cap) IsCanary() bool { return cap.canary }

// Valid reports whether cap is non-zero (minted/verified). It does not
// check expiry or scope; use Check.
func (cap Cap) Valid() bool { return cap.token != "" && cap.claims.ID != "" }

func (cap Cap) now() time.Time {
	if cap.issuer != nil {
		return cap.issuer.clock()
	}
	return time.Now()
}

type capCheckReq struct {
	action, resource string
	tenant           string
	tenantSet        bool // false = caller imposes no tenant constraint
	amount, bytes    int64
	now              time.Time
	nowSet           bool // use now instead of reading the clock again
	// scopeChecked: caller (Require's checkSpec) already enforced
	// action/resource/tenant at least as strictly as check would
	// for these exact values; skip the duplicate subset tests.
	// Expiry, revocation, ceilings and max_uses are still checked.
	scopeChecked bool
}

func (cap Cap) check(req capCheckReq) error {
	if !cap.Valid() {
		return ErrCapInvalid
	}
	if cap.canary {
		cap.fireCanary("check")
		return ErrCapCanary
	}
	now := req.now
	if !req.nowSet {
		now = cap.now()
	}
	cl := cap.claims
	if !cl.NotBefore.IsZero() && now.Before(cl.NotBefore) {
		return ErrCapNotYetValid
	}
	if cl.ExpiresAt.IsZero() || !now.Before(cl.ExpiresAt) {
		return ErrCapExpired
	}
	if cap.issuer != nil {
		if err := cap.issuer.checkRevokedAt(cl, now); err != nil {
			return err
		}
	}
	if !req.scopeChecked && req.action != "" && !actionSubset(req.action, cl.Action) {
		// actionSubset(req, cap) also handles req patterns: a cap for
		// invoice:read does not cover a request for invoice:*.
		if !(cl.Action == "" || cl.Action == "*") {
			return fmt.Errorf("%w: action %q not in %q", ErrCapScope, req.action, cl.Action)
		}
	}
	if !req.scopeChecked && req.resource != "" && !resourceSubset(req.resource, cl.Resource) {
		if !(cl.Resource == "" || cl.Resource == "*") {
			return fmt.Errorf("%w: resource %q not in %q", ErrCapScope, req.resource, cl.Resource)
		}
	}
	if !req.scopeChecked && req.tenantSet && cl.Tenant != "" && cl.Tenant != req.tenant {
		return fmt.Errorf("%w: tenant %q not in %q", ErrCapScope, req.tenant, cl.Tenant)
	}
	if req.amount < 0 || req.bytes < 0 {
		return fmt.Errorf("%w: negative amount/bytes", ErrCapInvalid)
	}
	if cl.MaxAmount > 0 && req.amount > cl.MaxAmount {
		return fmt.Errorf("%w: amount %d > max_amount %d", ErrCapScope, req.amount, cl.MaxAmount)
	}
	if cl.MaxBytes > 0 && req.bytes > cl.MaxBytes {
		return fmt.Errorf("%w: bytes %d > max_bytes %d", ErrCapScope, req.bytes, cl.MaxBytes)
	}
	if cl.MaxUses > 0 && cap.usesPeek() >= int64(cl.MaxUses) {
		return ErrCapExhausted
	}
	return nil
}

// Check validates cap for one operation without consuming a use:
// expiry/nbf, epoch/denylist (when the issuer is known), action and
// resource coverage, tenant, amount and bytes ceilings, and that
// max_uses is not already exhausted. Empty action/resource impose no
// constraint on that dimension; tenant is the tenant being accessed
// (a tenant-bound cap fails Check for any other tenant, including "").
// Use Consume to also spend one use (Require does this for you).
func (cap Cap) Check(action, resource, tenant string, amount, bytes int64) error {
	return cap.check(capCheckReq{
		action: action, resource: resource,
		tenant: tenant, tenantSet: true,
		amount: amount, bytes: bytes,
	})
}

func (cap Cap) usesPeek() int64 {
	if cap.uses != nil {
		return cap.uses.n.Load()
	}
	if cap.issuer != nil {
		cap.issuer.mu.RLock()
		e := cap.issuer.usesReg[cap.claims.ID]
		cap.issuer.mu.RUnlock()
		if e != nil {
			return e.uses.Load()
		}
	}
	return 0
}

// Consume is Check plus atomically spending one use and one rate slot
// (fixed one-minute window per cap ID/lineage).
// In-process caps spend from the shared lineage counter; wire caps
// (from Verify) spend from the issuer's bounded use registry keyed by
// token ID, shared across all attenuations of that ID.
func (cap Cap) Consume(action, resource, tenant string, amount, bytes int64) error {
	if err := cap.Check(action, resource, tenant, amount, bytes); err != nil {
		return err
	}
	return cap.consume()
}

func (cap Cap) consume() error {
	return cap.consumeAt(cap.now())
}

// consumeAt is consume against a caller-supplied now (Require reads
// the clock once for verify+spec+consume).
func (cap Cap) consumeAt(now time.Time) error {
	cl := cap.claims
	if cl.MaxUses == 0 && cl.RatePerMin == 0 {
		return nil
	}
	if cap.uses != nil {
		return consumeCounter(cap.uses, cl, now)
	}
	if cap.issuer == nil {
		return ErrCapInvalid
	}
	iss := cap.issuer
	iss.mu.Lock()
	e := iss.usesReg[cl.ID]
	if e == nil {
		if len(iss.usesReg) >= iss.useRegistryCap {
			for k, v := range iss.usesReg {
				if !v.exp.After(now) {
					delete(iss.usesReg, k)
				}
			}
			if len(iss.usesReg) >= iss.useRegistryCap {
				iss.mu.Unlock()
				return ErrCapRegistryFull
			}
		}
		e = &capUseEntry{exp: cl.ExpiresAt}
		iss.usesReg[cl.ID] = e
	} else if cl.ExpiresAt.After(e.exp) {
		e.exp = cl.ExpiresAt
	}
	iss.mu.Unlock()
	return consumeEntry(e, cl, now)
}

func consumeCounter(c *capUseCounter, cl CapClaims, now time.Time) error {
	if cl.MaxUses > 0 {
		for {
			n := c.n.Load()
			if n >= int64(cl.MaxUses) {
				return ErrCapExhausted
			}
			if c.n.CompareAndSwap(n, n+1) {
				break
			}
		}
	}
	if cl.RatePerMin > 0 {
		c.mu.Lock()
		if now.Sub(c.windowStart) >= time.Minute {
			c.windowStart, c.windowCount = now, 0
		}
		if c.windowCount >= cl.RatePerMin {
			c.mu.Unlock()
			if cl.MaxUses > 0 {
				c.n.Add(-1) // refund: rate denial must not spend a use
			}
			return ErrCapRate
		}
		c.windowCount++
		c.mu.Unlock()
	}
	return nil
}

func consumeEntry(e *capUseEntry, cl CapClaims, now time.Time) error {
	if cl.MaxUses > 0 {
		for {
			n := e.uses.Load()
			if n >= int64(cl.MaxUses) {
				return ErrCapExhausted
			}
			if e.uses.CompareAndSwap(n, n+1) {
				break
			}
		}
	}
	if cl.RatePerMin > 0 {
		e.mu.Lock()
		if now.Sub(e.windowStart) >= time.Minute {
			e.windowStart, e.windowCount = now, 0
		}
		if e.windowCount >= cl.RatePerMin {
			e.mu.Unlock()
			if cl.MaxUses > 0 {
				e.uses.Add(-1)
			}
			return ErrCapRate
		}
		e.windowCount++
		e.mu.Unlock()
	}
	return nil
}

func (cap Cap) fireCanary(via string) {
	if cap.issuer == nil {
		return
	}
	_ = cap.issuer.emit(SecurityEvent{
		Kind:    "canary.present",
		Tenant:  cap.claims.Tenant,
		Subject: cap.claims.Subject,
		Detail: map[string]string{
			"id": cap.claims.ID, "via": via, "key_id": cap.issuer.keyID,
		},
	})
}

// MintCanary mints a decoy cap no legitimate path uses. Any presentation
// (Verify, Require, Check, Consume) fires canary.present to the sink
// and denies. Optional claims set tenant/subject labels; action,
// resource, expiry (long-lived) and the canary flag are forced.
func (iss *CapIssuer) MintCanary(labels ...CapClaims) (Cap, error) {
	var cl CapClaims
	if len(labels) > 0 {
		cl = labels[0]
	}
	cl.Action = "canary:present"
	cl.Resource = "canary/*"
	cl.ExpiresAt = iss.clock().Add(iss.canaryTTL)
	cl.NotBefore = time.Time{}
	cl.MaxUses, cl.MaxBytes, cl.MaxAmount, cl.RatePerMin = 0, 0, 0, 0
	if cl.Purpose == "" {
		cl.Purpose = "canary"
	}
	return iss.mint(cl, true)
}

func randomCapID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ---- CapConfig: integrator wiring ----

// CapConfig bundles cap settings for Config.Caps (integrator wiring)
// and for cfg.Require / cfg.ExchangeIdentity. Every parameter is
// configurable via the struct or the WithCapXxx config functions.
type CapConfig struct {
	Issuer *CapIssuer // pre-built issuer; wins over key fields below

	// Key material to build an issuer lazily when Issuer is nil.
	// Set exactly one of HMACKey / Ed25519PrivateKey /
	// Ed25519PublicKey (verify-only).
	HMACKey           []byte
	Ed25519PrivateKey ed25519.PrivateKey
	Ed25519PublicKey  ed25519.PublicKey
	KeyID             string

	Header string // token header, default "Authorization"
	Scheme string // auth scheme, default "Cap"; "-" = raw token value
	Sink   SecurityEventSink
	Skip   func(c Ctx) bool

	DefaultTTL time.Duration
	MaxTTL     time.Duration // <0 disables ceiling
	Clock      func() time.Time

	MaxTokenBytes  int
	MaxCaveats     int
	DenylistCap    int
	UseRegistryCap int

	mu       sync.Mutex
	built    *CapIssuer
	builtPtr atomic.Pointer[CapIssuer] // lock-free read after first build
	buildErr error
	manifest *capManifestRegistry
}

// CapOption configures a CapConfig.
type CapOption func(*CapConfig)

func WithCapIssuer(iss *CapIssuer) CapOption {
	return func(c *CapConfig) { c.Issuer = iss }
}
func WithCapHMACKey(key []byte) CapOption {
	return func(c *CapConfig) { c.HMACKey = key }
}
func WithCapEd25519PrivateKey(k ed25519.PrivateKey) CapOption {
	return func(c *CapConfig) { c.Ed25519PrivateKey = k }
}
func WithCapEd25519PublicKey(k ed25519.PublicKey) CapOption {
	return func(c *CapConfig) { c.Ed25519PublicKey = k }
}
func WithCapKeyID(id string) CapOption {
	return func(c *CapConfig) { c.KeyID = id }
}
func WithCapHeader(h string) CapOption {
	return func(c *CapConfig) { c.Header = h }
}
func WithCapScheme(s string) CapOption {
	return func(c *CapConfig) { c.Scheme = s }
}
func WithCapSink(s SecurityEventSink) CapOption {
	return func(c *CapConfig) { c.Sink = s }
}
func WithCapSkip(fn func(c Ctx) bool) CapOption {
	return func(c *CapConfig) { c.Skip = fn }
}
func WithCapTTL(defaultTTL, maxTTL time.Duration) CapOption {
	return func(c *CapConfig) { c.DefaultTTL, c.MaxTTL = defaultTTL, maxTTL }
}
func WithCapClock(now func() time.Time) CapOption {
	return func(c *CapConfig) { c.Clock = now }
}
func WithCapLimits(maxTokenBytes, maxCaveats int) CapOption {
	return func(c *CapConfig) { c.MaxTokenBytes, c.MaxCaveats = maxTokenBytes, maxCaveats }
}

// NewCapConfig builds a CapConfig from config functions.
func NewCapConfig(opts ...CapOption) *CapConfig {
	cfg := &CapConfig{}
	for _, o := range opts {
		if o != nil {
			o(cfg)
		}
	}
	return cfg
}

// ResolveIssuer returns the configured issuer, building it from key
// material on first use. The integrator calls this at startup so a
// misconfigured Caps fails loudly instead of at first request.
func (cfg *CapConfig) ResolveIssuer() (*CapIssuer, error) {
	if cfg == nil {
		return nil, ErrCapNoIssuer
	}
	if cfg.Issuer != nil {
		return cfg.Issuer, nil
	}
	if iss := cfg.builtPtr.Load(); iss != nil {
		return iss, nil
	}
	cfg.mu.Lock()
	defer cfg.mu.Unlock()
	if cfg.built != nil || cfg.buildErr != nil {
		return cfg.built, cfg.buildErr
	}
	var opts []CapIssuerOption
	if cfg.KeyID != "" {
		opts = append(opts, IssuerKeyID(cfg.KeyID))
	}
	if cfg.Sink != nil {
		opts = append(opts, IssuerSink(cfg.Sink))
	}
	if cfg.Clock != nil {
		opts = append(opts, IssuerClock(cfg.Clock))
	}
	opts = append(opts,
		IssuerLimits(cfg.MaxTokenBytes, cfg.MaxCaveats),
		IssuerTTL(cfg.DefaultTTL, cfg.MaxTTL),
		IssuerRegistryCaps(cfg.DenylistCap, cfg.UseRegistryCap),
	)
	keys := 0
	for _, set := range []bool{len(cfg.HMACKey) > 0, len(cfg.Ed25519PrivateKey) > 0, len(cfg.Ed25519PublicKey) > 0} {
		if set {
			keys++
		}
	}
	switch {
	case keys == 0:
		cfg.buildErr = ErrCapNoIssuer
	case keys > 1:
		cfg.buildErr = fmt.Errorf("%w: set exactly one of HMACKey/Ed25519PrivateKey/Ed25519PublicKey", ErrCapInvalid)
	case len(cfg.HMACKey) > 0:
		cfg.built, cfg.buildErr = NewHMACCapIssuer(cfg.HMACKey, opts...)
	case len(cfg.Ed25519PrivateKey) > 0:
		cfg.built, cfg.buildErr = NewEd25519CapIssuer(cfg.Ed25519PrivateKey, opts...)
	default:
		cfg.built, cfg.buildErr = NewEd25519CapVerifier(cfg.Ed25519PublicKey, opts...)
	}
	if cfg.built != nil {
		cfg.builtPtr.Store(cfg.built)
	}
	return cfg.built, cfg.buildErr
}

func (cfg *CapConfig) header() string {
	if cfg != nil && cfg.Header != "" {
		return cfg.Header
	}
	return "Authorization"
}

func (cfg *CapConfig) scheme() string {
	if cfg != nil && cfg.Scheme != "" {
		return cfg.Scheme
	}
	return "Cap"
}

// defaultCapConfig is the bridge for package-level Require when the
// integrator wires Config.Caps: New() (integrator) calls
// SetDefaultCapConfig(cfg.Caps) once at startup. Explicit
// RequireIssuer / RequireConfig options always win.
var defaultCapConfig atomic.Pointer[CapConfig]

// SetDefaultCapConfig installs the app-wide cap config used by
// package-level Require/ExchangeIdentity without an explicit issuer.
func SetDefaultCapConfig(cfg *CapConfig) { defaultCapConfig.Store(cfg) }

// CapFromCtx returns the cap stored by Require/ExchangeIdentity.
func CapFromCtx(c Ctx) (Cap, bool) {
	if c == nil {
		return Cap{}, false
	}
	cap, ok := c.Ext(CapExtKey).(Cap)
	return cap, ok && cap.Valid()
}

// ClaimsFromCtx returns the verified claims stored by
// Require/ExchangeIdentity.
func ClaimsFromCtx(c Ctx) (CapClaims, bool) {
	if c == nil {
		return CapClaims{}, false
	}
	cl, ok := c.Ext(CapClaimsExtKey).(CapClaims)
	return cl, ok
}
