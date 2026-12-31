package vayu

// Kavach P2 proof layer (v7.3.0): TLS-exporter channel binding,
// RFC 9421 HTTP Message Signatures + RFC 9530 Content-Digest with a
// fixed non-negotiable component set, a sharded fail-closed replay
// cache, asymmetric JWT (EdDSA/ES256) with JWKS rotation, and DPoP
// (RFC 9449) sender-constrained proof verification.
//
// Design rules (from the Kavach architecture):
//   - Algorithm is resolved from the key record, never trusted from
//     the message. A message naming a different alg is rejected.
//   - The covered component set is fixed per message kind; a signer
//     cannot omit the channel binding, digest, or authorization.
//   - Replay cache keys are hashed, sharded, fixed-size, and
//     fail-closed when full: valid nonces are never evicted under
//     attack to make room.
//   - Everything is opt-in; plain routes pay nothing.
//
// Interop honesty: signing/verification here is self-consistent and
// follows RFC 9421 signature-base construction for the fixed set, but
// no RFC 9421 Appendix B test vector is asserted (the fixed set, tag,
// and channel-binding component are Kavach-specific anyway, and ES256
// uses raw R||S). Treat cross-implementation interop as unproven until
// a vector/peer test exists.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Channel binding (TLS exporter)
// ---------------------------------------------------------------------------

const (
	channelBindingLabel   = "EXPORTER-vayu-kavach-channel-binding"
	channelBindingContext = "vayu-kavach/v1"
	channelBindingLen     = 32
)

// ChannelBindingFromState derives the channel binding for a TLS
// connection from the TLS exporter (RFC 9266-style). Both ends of the
// same connection derive the same value; a proof captured on one
// connection cannot verify on another. Identical over TCP-TLS and
// QUIC (same TLS 1.3 exporter), stable across QUIC migration.
//
// Fails closed: nil state, incomplete handshake, or a connection
// without exporter support returns an error, never a zero binding.
func ChannelBindingFromState(state *tls.ConnectionState) ([]byte, error) {
	if state == nil {
		return nil, errors.New("vayu: no TLS state for channel binding")
	}
	if !state.HandshakeComplete {
		return nil, errors.New("vayu: TLS handshake not complete for channel binding")
	}
	b, err := state.ExportKeyingMaterial(channelBindingLabel, []byte(channelBindingContext), channelBindingLen)
	if err != nil {
		return nil, fmt.Errorf("vayu: channel binding exporter: %w", err)
	}
	if len(b) != channelBindingLen {
		return nil, errors.New("vayu: channel binding exporter returned wrong length")
	}
	return b, nil
}

// ChannelBinding derives the channel binding for the request's
// connection. Integrator note: add `ChannelBinding() ([]byte, error)`
// to ExchangeContext in ctx_interfaces.go — the method already exists
// on *ctx (below), so the interface addition is one line.
func ChannelBinding(c Ctx) ([]byte, error) {
	if c == nil {
		return nil, errors.New("vayu: nil ctx for channel binding")
	}
	if cb, ok := c.(interface{ ChannelBinding() ([]byte, error) }); ok {
		return cb.ChannelBinding()
	}
	return ChannelBindingFromState(c.TLSState())
}

// ChannelBinding on *ctx (see integrator note on the free function).
func (c *ctx) ChannelBinding() ([]byte, error) {
	return ChannelBindingFromState(c.tlsState)
}

// ---------------------------------------------------------------------------
// Proof keys
// ---------------------------------------------------------------------------

// Proof algorithms. The string is the key-record algorithm; message
// parameters naming anything else are rejected.
const (
	ProofAlgEd25519 = "ed25519" // RFC 9421 alg name
	ProofAlgES256   = "es256"   // ECDSA P-256 + SHA-256, raw R||S
)

// ProofKey is a key record: identity + algorithm + key material.
// Private is required only for signing.
type ProofKey struct {
	ID      string
	Alg     string // ProofAlgEd25519 | ProofAlgES256
	Public  crypto.PublicKey
	Private crypto.Signer
}

// NewEd25519ProofKey builds a key record from an Ed25519 keypair
// (priv may be nil for verify-only).
func NewEd25519ProofKey(id string, priv ed25519.PrivateKey) ProofKey {
	k := ProofKey{ID: id, Alg: ProofAlgEd25519}
	if priv != nil {
		k.Private = priv
		k.Public = priv.Public()
	}
	return k
}

// NewES256ProofKey builds a key record from a P-256 keypair.
func NewES256ProofKey(id string, priv *ecdsa.PrivateKey) ProofKey {
	k := ProofKey{ID: id, Alg: ProofAlgES256}
	if priv != nil {
		k.Private = priv
		k.Public = &priv.PublicKey
	}
	return k
}

// GenerateProofKey creates a fresh keypair for alg.
func GenerateProofKey(id, alg string) (ProofKey, error) {
	switch alg {
	case ProofAlgEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return ProofKey{}, err
		}
		return NewEd25519ProofKey(id, priv), nil
	case ProofAlgES256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return ProofKey{}, err
		}
		return NewES256ProofKey(id, priv), nil
	}
	return ProofKey{}, fmt.Errorf("vayu: unsupported proof algorithm %q", alg)
}

func (k ProofKey) validate(signing bool) error {
	if k.ID == "" || len(k.ID) > 128 {
		return errors.New("vayu: proof key id empty or too long")
	}
	switch k.Alg {
	case ProofAlgEd25519:
		if _, ok := k.Public.(ed25519.PublicKey); !ok && k.Public != nil {
			return errors.New("vayu: ed25519 key record holds non-ed25519 public key")
		}
	case ProofAlgES256:
		pub, ok := k.Public.(*ecdsa.PublicKey)
		if k.Public != nil && (!ok || pub.Curve != elliptic.P256()) {
			return errors.New("vayu: es256 key record holds non-P-256 public key")
		}
	default:
		return fmt.Errorf("vayu: unsupported proof algorithm %q", k.Alg)
	}
	if signing && k.Private == nil {
		return errors.New("vayu: proof key has no private key for signing")
	}
	if !signing && k.Public == nil {
		return errors.New("vayu: proof key has no public key for verification")
	}
	return nil
}

func (k ProofKey) sign(msg []byte) ([]byte, error) {
	switch k.Alg {
	case ProofAlgEd25519:
		priv, ok := k.Private.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("vayu: ed25519 private key type mismatch")
		}
		return ed25519.Sign(priv, msg), nil
	case ProofAlgES256:
		priv, ok := k.Private.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("vayu: es256 private key type mismatch")
		}
		digest := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	}
	return nil, fmt.Errorf("vayu: unsupported proof algorithm %q", k.Alg)
}

func (k ProofKey) verify(msg, sig []byte) error {
	switch k.Alg {
	case ProofAlgEd25519:
		pub, ok := k.Public.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return errors.New("vayu: ed25519 public key invalid")
		}
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
			return errors.New("vayu: proof signature invalid")
		}
		return nil
	case ProofAlgES256:
		pub, ok := k.Public.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return errors.New("vayu: es256 signature invalid")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if r.Sign() <= 0 || s.Sign() <= 0 {
			return errors.New("vayu: es256 signature invalid")
		}
		digest := sha256.Sum256(msg)
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return errors.New("vayu: proof signature invalid")
		}
		return nil
	}
	return fmt.Errorf("vayu: unsupported proof algorithm %q", k.Alg)
}

// ProofKeyResolver resolves a key id to its key record. The record's
// algorithm is authoritative.
type ProofKeyResolver func(keyID string) (ProofKey, error)

// ProofKeyring is a concurrency-safe in-memory resolver with rotation
// (Add new, Remove old after overlap).
type ProofKeyring struct {
	mu   sync.RWMutex
	keys map[string]ProofKey
}

// NewProofKeyring builds a keyring from key records.
func NewProofKeyring(keys ...ProofKey) (*ProofKeyring, error) {
	kr := &ProofKeyring{keys: map[string]ProofKey{}}
	for _, k := range keys {
		if err := kr.Add(k); err != nil {
			return nil, err
		}
	}
	return kr, nil
}

// Add inserts or replaces a key record (rotation: add new kid, then
// Remove the old one once signers have moved).
func (kr *ProofKeyring) Add(k ProofKey) error {
	if err := k.validate(false); err != nil {
		// Signing-only records still need a public half for the ring.
		if k.Private != nil && k.Public == nil {
			k.Public = k.Private.Public()
		} else {
			return err
		}
	}
	kr.mu.Lock()
	kr.keys[k.ID] = k
	kr.mu.Unlock()
	return nil
}

// Remove deletes a key record; proofs naming it fail closed after.
func (kr *ProofKeyring) Remove(id string) {
	kr.mu.Lock()
	delete(kr.keys, id)
	kr.mu.Unlock()
}

// Resolve implements ProofKeyResolver.
func (kr *ProofKeyring) Resolve(id string) (ProofKey, error) {
	kr.mu.RLock()
	k, ok := kr.keys[id]
	kr.mu.RUnlock()
	if !ok {
		return ProofKey{}, fmt.Errorf("vayu: unknown proof key %q", id)
	}
	return k, nil
}

// ---------------------------------------------------------------------------
// Replay cache (sharded, hashed, fixed-size, fail-closed)
// ---------------------------------------------------------------------------

var (
	ErrProofReplay     = errors.New("vayu: proof replay detected")
	ErrReplayCacheFull = errors.New("vayu: replay cache full (fail closed)")
	ErrProofExpired    = errors.New("vayu: proof expired or not yet valid")
	ErrProofInvalid    = errors.New("vayu: proof invalid")
	ErrChannelBinding  = errors.New("vayu: channel binding mismatch")
	ErrDigestMismatch  = errors.New("vayu: content-digest mismatch")
)

type replayShard struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time // hashed key -> expiry
	cap     int
}

// ReplayCache remembers seen nonces/jtis until their proofs expire.
// Keys are SHA-256 hashed (scope + nonce), sharded to avoid lock
// contention, and capacity is fixed: when a shard is full of unexpired
// entries, new proofs are REJECTED (fail closed) rather than evicting
// a valid nonce an attacker could then replay. Size it for peak
// proof rate × proof lifetime.
type ReplayCache struct {
	shards [64]*replayShard
}

// NewReplayCache creates a cache holding up to totalCapacity entries
// (default 65536, minimum 64).
func NewReplayCache(totalCapacity int) *ReplayCache {
	if totalCapacity <= 0 {
		totalCapacity = 65536
	}
	per := totalCapacity / 64
	if per < 1 {
		per = 1
	}
	c := &ReplayCache{}
	for i := range c.shards {
		c.shards[i] = &replayShard{entries: map[[32]byte]time.Time{}, cap: per}
	}
	return c
}

// CheckAndRecord atomically rejects a previously seen (scope, nonce)
// and otherwise records it until expires. Call it only AFTER the
// proof's signature verifies, so unauthenticated junk cannot fill the
// cache.
func (c *ReplayCache) CheckAndRecord(scope, nonce string, expires time.Time) error {
	if c == nil {
		return errors.New("vayu: replay cache required (fail closed)")
	}
	if nonce == "" || len(nonce) > 256 {
		return ErrProofInvalid
	}
	h := sha256.Sum256([]byte(scope + "\x00" + nonce))
	shard := c.shards[h[0]&63]
	now := time.Now()
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if exp, seen := shard.entries[h]; seen && exp.After(now) {
		return ErrProofReplay
	}
	if len(shard.entries) >= shard.cap {
		// Reclaim expired entries only; never evict live nonces.
		for k, exp := range shard.entries {
			if !exp.After(now) {
				delete(shard.entries, k)
			}
		}
		if len(shard.entries) >= shard.cap {
			return ErrReplayCacheFull
		}
	}
	shard.entries[h] = expires
	return nil
}

// Len returns the total recorded entries (including expired-not-yet-
// reclaimed).
func (c *ReplayCache) Len() int {
	n := 0
	for _, s := range c.shards {
		s.mu.Lock()
		n += len(s.entries)
		s.mu.Unlock()
	}
	return n
}

// ---------------------------------------------------------------------------
// RFC 9421 + 9530 fixed-set message signatures
// ---------------------------------------------------------------------------

// ProofMessage is the message being signed/verified. For requests,
// fill from the actual request (ProofMessageFromCtx); for responses
// set Status; for webhooks use SignWebhook/VerifyWebhook.
type ProofMessage struct {
	Method         string
	Authority      string // host[:port], lowercased on use
	Path           string // must start with /
	Query          string // raw query without leading ?
	ContentType    string
	Authorization  string // covered verbatim; empty = absent (see note)
	Body           []byte
	ChannelBinding []byte // from ChannelBinding(); required for requests/responses
	Status         int    // responses only
}

// Fixed covered-component sets. Non-negotiable: verification rejects
// any other set, order, or extra components.
var (
	proofRequestComponents  = []string{"@method", "@authority", "@path", "@query", "content-type", "content-digest", "authorization", "x-vayu-channel-binding"}
	proofResponseComponents = []string{"@status", "content-type", "content-digest", "x-vayu-channel-binding"}
	proofWebhookComponents  = []string{"@method", "@authority", "@path", "@query", "content-type", "content-digest"}
)

const (
	proofTagRequest  = "vayu-kavach-proof-v1"
	proofTagResponse = "vayu-kavach-response-v1"
	proofTagWebhook  = "vayu-kavach-webhook-v1"
)

// ContentDigest returns the RFC 9530 sha-256 Content-Digest value.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// SignOptions controls proof creation. Zero values: TTL 60s, random
// 128-bit nonce, created=now.
type SignOptions struct {
	TTL     time.Duration
	Nonce   string
	Created time.Time
	Label   string // signature label, default "sig1"
}

// VerifyOptions controls proof verification. Replay cache is required
// (fail closed) unless AllowReplay is explicitly set for idempotent
// internal hops — think hard before setting it.
type VerifyOptions struct {
	Replay      *ReplayCache
	AllowReplay bool
	MaxWindow   time.Duration // max expires-created, default 5m
	ClockSkew   time.Duration // default 30s
	Now         func() time.Time
	Label       string // expected label, default "sig1"
}

func (o VerifyOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// VerifiedProof is the result of successful verification.
type VerifiedProof struct {
	KeyID   string
	Alg     string
	Nonce   string
	Created time.Time
	Expires time.Time
	Tag     string
}

type proofParams struct {
	created int64
	expires int64
	nonce   string
	keyID   string
	tag     string
	alg     string // as claimed by message, if present (never trusted)
}

func componentValue(name string, msg ProofMessage, digest, cbHeader string) (string, error) {
	switch name {
	case "@method":
		if msg.Method == "" {
			return "", errors.New("vayu: proof message has no method")
		}
		return strings.ToUpper(msg.Method), nil
	case "@authority":
		if msg.Authority == "" {
			return "", errors.New("vayu: proof message has no authority")
		}
		return strings.ToLower(msg.Authority), nil
	case "@path":
		if !strings.HasPrefix(msg.Path, "/") {
			return "", errors.New("vayu: proof message path must start with /")
		}
		return msg.Path, nil
	case "@query":
		return "?" + msg.Query, nil
	case "@status":
		if msg.Status < 100 || msg.Status > 599 {
			return "", errors.New("vayu: proof message status invalid")
		}
		return strconv.Itoa(msg.Status), nil
	case "content-type":
		return strings.TrimSpace(msg.ContentType), nil
	case "content-digest":
		return digest, nil
	case "authorization":
		// Absent authorization is covered as the empty string, so
		// adding/swapping credentials after signing breaks the proof.
		// (Deviation from strict RFC 9421 field-presence rules,
		// deliberate for the fixed set.)
		return msg.Authorization, nil
	case "x-vayu-channel-binding":
		return cbHeader, nil
	}
	return "", fmt.Errorf("vayu: unknown proof component %q", name)
}

func signatureBase(components []string, msg ProofMessage, digest, cbHeader string, params proofParams) (string, error) {
	var b strings.Builder
	for _, comp := range components {
		v, err := componentValue(comp, msg, digest, cbHeader)
		if err != nil {
			return "", err
		}
		if strings.ContainsAny(v, "\r\n") {
			return "", ErrProofInvalid
		}
		b.WriteString(strconv.Quote(comp))
		b.WriteString(": ")
		b.WriteString(v)
		b.WriteByte('\n')
	}
	b.WriteString(strconv.Quote("@signature-params"))
	b.WriteString(": ")
	b.WriteString(signatureParamsValue(components, params))
	return b.String(), nil
}

func signatureParamsValue(components []string, p proofParams) string {
	var b strings.Builder
	b.WriteByte('(')
	for i, c := range components {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strconv.Quote(c))
	}
	b.WriteByte(')')
	fmt.Fprintf(&b, ";created=%d;expires=%d;nonce=%s;keyid=%s;tag=%s",
		p.created, p.expires, strconv.Quote(p.nonce), strconv.Quote(p.keyID), strconv.Quote(p.tag))
	return b.String()
}

func channelBindingHeader(binding []byte) string {
	return "sha-256=:" + base64.StdEncoding.EncodeToString(channelBindingDigest(binding)) + ":"
}

func signProof(key ProofKey, msg ProofMessage, components []string, tag string, requireBinding bool, opts SignOptions) (map[string]string, error) {
	if err := key.validate(true); err != nil {
		return nil, err
	}
	if requireBinding && len(msg.ChannelBinding) == 0 {
		return nil, errors.New("vayu: proof requires channel binding (fail closed)")
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if ttl > 5*time.Minute {
		return nil, errors.New("vayu: proof TTL exceeds 5m maximum")
	}
	created := opts.Created
	if created.IsZero() {
		created = time.Now()
	}
	nonce := opts.Nonce
	if nonce == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		nonce = base64.RawURLEncoding.EncodeToString(raw)
	}
	if len(nonce) < 8 || len(nonce) > 128 || strings.ContainsAny(nonce, "\"\\\r\n") {
		return nil, errors.New("vayu: proof nonce invalid")
	}
	label := opts.Label
	if label == "" {
		label = "sig1"
	}
	digest := ContentDigest(msg.Body)
	cbHeader := ""
	if requireBinding {
		cbHeader = channelBindingHeader(msg.ChannelBinding)
	}
	params := proofParams{
		created: created.Unix(), expires: created.Add(ttl).Unix(),
		nonce: nonce, keyID: key.ID, tag: tag,
	}
	base, err := signatureBase(components, msg, digest, cbHeader, params)
	if err != nil {
		return nil, err
	}
	sig, err := key.sign([]byte(base))
	if err != nil {
		return nil, err
	}
	headers := map[string]string{
		"Content-Digest":  digest,
		"Signature-Input": label + "=" + signatureParamsValue(components, params),
		"Signature":       label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":",
	}
	if requireBinding {
		headers["X-Vayu-Channel-Binding"] = cbHeader
	}
	return headers, nil
}

// SignRequest signs a request with the fixed component set and returns
// headers to attach (Content-Digest, Signature-Input, Signature,
// X-Vayu-Channel-Binding).
func SignRequest(key ProofKey, msg ProofMessage, opts SignOptions) (map[string]string, error) {
	return signProof(key, msg, proofRequestComponents, proofTagRequest, true, opts)
}

// SignResponse signs a response (status, content-type, digest,
// channel binding). Attach the returned headers to the response.
func SignResponse(key ProofKey, msg ProofMessage, opts SignOptions) (map[string]string, error) {
	return signProof(key, msg, proofResponseComponents, proofTagResponse, true, opts)
}

// SignWebhook signs an outbound webhook POST (no channel binding: the
// receiver is a different TLS endpoint; replay is bounded by
// nonce+expiry at the receiver). Authority/path/query come from url.
func SignWebhook(key ProofKey, rawURL string, body []byte, contentType string, opts SignOptions) (map[string]string, error) {
	msg, err := webhookMessage(rawURL, body, contentType)
	if err != nil {
		return nil, err
	}
	return signProof(key, msg, proofWebhookComponents, proofTagWebhook, false, opts)
}

func webhookMessage(rawURL string, body []byte, contentType string) (ProofMessage, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ProofMessage{}, fmt.Errorf("vayu: invalid webhook URL %q", rawURL)
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return ProofMessage{
		Method: "POST", Authority: u.Host, Path: path, Query: u.RawQuery,
		ContentType: contentType, Body: body,
	}, nil
}

// HeaderGetter reads a header by canonical name ("" if absent).
type HeaderGetter func(name string) string

func mapHeaderGetter(headers map[string]string) HeaderGetter {
	return func(name string) string {
		if v, ok := headers[name]; ok {
			return v
		}
		for k, v := range headers {
			if strings.EqualFold(k, name) {
				return v
			}
		}
		return ""
	}
}

func parseSignatureInput(value, label string) ([]string, proofParams, error) {
	var params proofParams
	if len(value) == 0 || len(value) > 4096 {
		return nil, params, ErrProofInvalid
	}
	prefix := label + "="
	if !strings.HasPrefix(value, prefix) {
		return nil, params, ErrProofInvalid
	}
	rest := value[len(prefix):]
	if !strings.HasPrefix(rest, "(") {
		return nil, params, ErrProofInvalid
	}
	end := strings.Index(rest, ")")
	if end < 0 {
		return nil, params, ErrProofInvalid
	}
	inner := strings.TrimSpace(rest[1:end])
	var components []string
	if inner != "" {
		for _, part := range strings.Split(inner, " ") {
			name, err := strconv.Unquote(part)
			if err != nil || name == "" || len(name) > 64 {
				return nil, params, ErrProofInvalid
			}
			components = append(components, name)
		}
	}
	seen := map[string]bool{}
	for _, kv := range strings.Split(rest[end+1:], ";") {
		if kv == "" {
			continue
		}
		k, v, found := strings.Cut(kv, "=")
		if !found || seen[k] {
			return nil, params, ErrProofInvalid
		}
		seen[k] = true
		switch k {
		case "created", "expires":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, params, ErrProofInvalid
			}
			if k == "created" {
				params.created = n
			} else {
				params.expires = n
			}
		case "nonce", "keyid", "tag", "alg":
			s, err := strconv.Unquote(v)
			if err != nil || len(s) > 256 {
				return nil, params, ErrProofInvalid
			}
			switch k {
			case "nonce":
				params.nonce = s
			case "keyid":
				params.keyID = s
			case "tag":
				params.tag = s
			case "alg":
				params.alg = s
			}
		default:
			return nil, params, ErrProofInvalid // unknown param: fail closed
		}
	}
	if params.created == 0 || params.expires == 0 || params.nonce == "" || params.keyID == "" {
		return nil, params, ErrProofInvalid
	}
	return components, params, nil
}

func parseSignature(value, label string) ([]byte, error) {
	if len(value) == 0 || len(value) > 4096 {
		return nil, ErrProofInvalid
	}
	prefix := label + "=:"
	if !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, ":") {
		return nil, ErrProofInvalid
	}
	sig, err := base64.StdEncoding.DecodeString(value[len(prefix) : len(value)-1])
	if err != nil || len(sig) == 0 || len(sig) > 512 {
		return nil, ErrProofInvalid
	}
	return sig, nil
}

func verifyProof(msg ProofMessage, get HeaderGetter, resolve ProofKeyResolver, components []string, tag string, requireBinding bool, opts VerifyOptions) (VerifiedProof, error) {
	var out VerifiedProof
	if resolve == nil {
		return out, errors.New("vayu: proof key resolver required")
	}
	if opts.Replay == nil && !opts.AllowReplay {
		return out, errors.New("vayu: replay cache required (fail closed); set AllowReplay only for idempotent hops")
	}
	label := opts.Label
	if label == "" {
		label = "sig1"
	}
	gotComponents, params, err := parseSignatureInput(get("Signature-Input"), label)
	if err != nil {
		return out, err
	}
	if len(gotComponents) != len(components) {
		return out, ErrProofInvalid
	}
	for i := range components {
		if gotComponents[i] != components[i] {
			return out, ErrProofInvalid // fixed set, fixed order
		}
	}
	if params.tag != tag {
		return out, ErrProofInvalid
	}
	// Digest: recomputed from the actual body, compared to header.
	digest := ContentDigest(msg.Body)
	if subtle.ConstantTimeCompare([]byte(get("Content-Digest")), []byte(digest)) != 1 {
		return out, ErrDigestMismatch
	}
	// Channel binding: header must match THIS connection's binding.
	cbHeader := ""
	if requireBinding {
		if len(msg.ChannelBinding) == 0 {
			return out, ErrChannelBinding
		}
		cbHeader = channelBindingHeader(msg.ChannelBinding)
		if subtle.ConstantTimeCompare([]byte(get("X-Vayu-Channel-Binding")), []byte(cbHeader)) != 1 {
			return out, ErrChannelBinding
		}
	}
	// Time window.
	maxWindow := opts.MaxWindow
	if maxWindow <= 0 {
		maxWindow = 5 * time.Minute
	}
	skew := opts.ClockSkew
	if skew <= 0 {
		skew = 30 * time.Second
	}
	created := time.Unix(params.created, 0)
	expires := time.Unix(params.expires, 0)
	if !expires.After(created) || expires.Sub(created) > maxWindow {
		return out, ErrProofInvalid
	}
	now := opts.now()
	if now.Before(created.Add(-skew)) || now.After(expires.Add(skew)) {
		return out, ErrProofExpired
	}
	// Key + algorithm from the record, never the message.
	key, err := resolve(params.keyID)
	if err != nil {
		return out, err
	}
	if err := key.validate(false); err != nil {
		return out, err
	}
	if key.ID != params.keyID {
		return out, ErrProofInvalid
	}
	if params.alg != "" && params.alg != key.Alg {
		return out, ErrProofInvalid
	}
	sig, err := parseSignature(get("Signature"), label)
	if err != nil {
		return out, err
	}
	base, err := signatureBase(components, msg, digest, cbHeader, params)
	if err != nil {
		return out, err
	}
	if err := key.verify([]byte(base), sig); err != nil {
		return out, err
	}
	// Replay check last (only authenticated nonces enter the cache),
	// scoped by key so key rotation does not reset replay state for
	// other keys and one key cannot burn another's nonces.
	if opts.Replay != nil {
		if err := opts.Replay.CheckAndRecord("proof:"+key.ID, params.nonce, expires.Add(skew)); err != nil {
			return out, err
		}
	}
	return VerifiedProof{
		KeyID: key.ID, Alg: key.Alg, Nonce: params.nonce,
		Created: created, Expires: expires, Tag: tag,
	}, nil
}

// VerifyRequest verifies a signed request against the fixed set.
func VerifyRequest(msg ProofMessage, headers map[string]string, resolve ProofKeyResolver, opts VerifyOptions) (VerifiedProof, error) {
	return verifyProof(msg, mapHeaderGetter(headers), resolve, proofRequestComponents, proofTagRequest, true, opts)
}

// VerifyResponse verifies a signed response.
func VerifyResponse(msg ProofMessage, headers map[string]string, resolve ProofKeyResolver, opts VerifyOptions) (VerifiedProof, error) {
	return verifyProof(msg, mapHeaderGetter(headers), resolve, proofResponseComponents, proofTagResponse, true, opts)
}

// VerifyWebhook verifies an inbound webhook signature for rawURL
// (the URL as the receiver sees it: authority/path/query must match
// what the sender signed).
func VerifyWebhook(rawURL string, body []byte, contentType string, headers map[string]string, resolve ProofKeyResolver, opts VerifyOptions) (VerifiedProof, error) {
	msg, err := webhookMessage(rawURL, body, contentType)
	if err != nil {
		return VerifiedProof{}, err
	}
	return verifyProof(msg, mapHeaderGetter(headers), resolve, proofWebhookComponents, proofTagWebhook, false, opts)
}

// ProofMessageFromCtx builds the ProofMessage for the current request,
// including its channel binding. Fails closed without TLS.
func ProofMessageFromCtx(c Ctx) (ProofMessage, error) {
	binding, err := ChannelBinding(c)
	if err != nil {
		return ProofMessage{}, err
	}
	query := ""
	if rq, ok := c.(interface{ RawQuery() string }); ok {
		query = rq.RawQuery()
	}
	return ProofMessage{
		Method:         c.Method(),
		Authority:      c.Host(),
		Path:           c.Path(),
		Query:          query,
		ContentType:    c.Get("Content-Type"),
		Authorization:  c.Get("Authorization"),
		Body:           c.Body(),
		ChannelBinding: binding,
	}, nil
}

// VerifyCtxRequest verifies the current request's proof.
func VerifyCtxRequest(c Ctx, resolve ProofKeyResolver, opts VerifyOptions) (VerifiedProof, error) {
	msg, err := ProofMessageFromCtx(c)
	if err != nil {
		return VerifiedProof{}, err
	}
	return verifyProof(msg, func(name string) string { return c.Get(name) },
		resolve, proofRequestComponents, proofTagRequest, true, opts)
}

// RequireProof is middleware rejecting requests without a valid,
// channel-bound, non-replayed proof (401). The VerifiedProof is stored
// in Locals("kavach.proof") for handlers/cap presentation.
func RequireProof(resolve ProofKeyResolver, opts VerifyOptions) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			proof, err := VerifyCtxRequest(c, resolve, opts)
			if err != nil {
				return Err(401, "proof verification failed")
			}
			c.Locals("kavach.proof", proof)
			return next(c)
		}
	}
}

// ---------------------------------------------------------------------------
// JWK / JWKS / JWT (asymmetric only)
// ---------------------------------------------------------------------------

// JWK is the subset of RFC 7517 this package accepts: OKP Ed25519 and
// EC P-256, sig use. Anything else is rejected at parse time.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	// D must never appear in a published/accepted public JWK.
	D string `json:"d,omitempty"`
}

// PublicKey validates and materialises the JWK.
func (j JWK) PublicKey() (crypto.PublicKey, string, error) {
	if j.D != "" {
		return nil, "", errors.New("vayu: JWK contains private key material")
	}
	if j.Use != "" && j.Use != "sig" {
		return nil, "", fmt.Errorf("vayu: JWK use %q not sig", j.Use)
	}
	switch j.Kty {
	case "OKP":
		if j.Crv != "Ed25519" {
			return nil, "", fmt.Errorf("vayu: unsupported OKP curve %q", j.Crv)
		}
		raw, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, "", errors.New("vayu: invalid Ed25519 JWK x")
		}
		return ed25519.PublicKey(raw), "EdDSA", nil
	case "EC":
		if j.Crv != "P-256" {
			return nil, "", fmt.Errorf("vayu: unsupported EC curve %q", j.Crv)
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(j.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(j.Y)
		if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
			return nil, "", errors.New("vayu: invalid EC JWK coordinates")
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(),
			X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if !elliptic.P256().IsOnCurve(pub.X, pub.Y) {
			return nil, "", errors.New("vayu: EC JWK point not on P-256")
		}
		return pub, "ES256", nil
	}
	return nil, "", fmt.Errorf("vayu: unsupported JWK kty %q", j.Kty)
}

// JWKFromPublicKey renders a public key as a JWK.
func JWKFromPublicKey(kid string, pub crypto.PublicKey) (JWK, error) {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		return JWK{Kty: "OKP", Kid: kid, Use: "sig", Alg: "EdDSA", Crv: "Ed25519",
			X: base64.RawURLEncoding.EncodeToString(p)}, nil
	case *ecdsa.PublicKey:
		if p.Curve != elliptic.P256() {
			return JWK{}, errors.New("vayu: only P-256 EC keys supported")
		}
		x := make([]byte, 32)
		y := make([]byte, 32)
		p.X.FillBytes(x)
		p.Y.FillBytes(y)
		return JWK{Kty: "EC", Kid: kid, Use: "sig", Alg: "ES256", Crv: "P-256",
			X: base64.RawURLEncoding.EncodeToString(x),
			Y: base64.RawURLEncoding.EncodeToString(y)}, nil
	}
	return JWK{}, fmt.Errorf("vayu: unsupported public key type %T", pub)
}

// JWKThumbprint is the RFC 7638 thumbprint (base64url SHA-256 of the
// canonical required-members JSON). Used for DPoP cnf.jkt and Cap
// PoPThumb binding.
func JWKThumbprint(pub crypto.PublicKey) (string, error) {
	jwk, err := JWKFromPublicKey("", pub)
	if err != nil {
		return "", err
	}
	var canonical string
	switch jwk.Kty {
	case "OKP":
		canonical = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, jwk.X)
	case "EC":
		canonical = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, jwk.X, jwk.Y)
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// JWKS is a kid-addressed key set with atomic rotation.
type JWKS struct {
	mu   sync.RWMutex
	keys map[string]jwtKeyRecord
}

type jwtKeyRecord struct {
	alg string // EdDSA | ES256
	pub crypto.PublicKey
}

// ParseJWKS parses a JWKS document (bounded: 256 KiB, 64 keys, every
// key validated, duplicate kids rejected, alg if present must match
// the key type).
func ParseJWKS(data []byte) (*JWKS, error) {
	if len(data) == 0 || len(data) > 256<<10 {
		return nil, errors.New("vayu: JWKS empty or too large")
	}
	var doc struct {
		Keys []JWK `json:"keys"`
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("vayu: parse JWKS: %w", err)
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > 64 {
		return nil, errors.New("vayu: JWKS must contain 1..64 keys")
	}
	s := &JWKS{keys: map[string]jwtKeyRecord{}}
	for _, j := range doc.Keys {
		if j.Kid == "" || len(j.Kid) > 128 {
			return nil, errors.New("vayu: JWKS key without valid kid")
		}
		if _, dup := s.keys[j.Kid]; dup {
			return nil, fmt.Errorf("vayu: duplicate JWKS kid %q", j.Kid)
		}
		pub, alg, err := j.PublicKey()
		if err != nil {
			return nil, err
		}
		if j.Alg != "" && j.Alg != alg {
			return nil, fmt.Errorf("vayu: JWKS kid %q alg %q does not match key type", j.Kid, j.Alg)
		}
		s.keys[j.Kid] = jwtKeyRecord{alg: alg, pub: pub}
	}
	return s, nil
}

// Rotate atomically replaces the key set (rotation: publish old+new,
// then new only; in-flight verifications see one consistent set).
func (s *JWKS) Rotate(data []byte) error {
	next, err := ParseJWKS(data)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.keys = next.keys
	s.mu.Unlock()
	return nil
}

// Kids returns sorted key ids currently trusted.
func (s *JWKS) Kids() []string {
	s.mu.RLock()
	out := make([]string, 0, len(s.keys))
	for kid := range s.keys {
		out = append(out, kid)
	}
	s.mu.RUnlock()
	sort.Strings(out)
	return out
}

func (s *JWKS) lookup(kid string) (jwtKeyRecord, bool) {
	s.mu.RLock()
	rec, ok := s.keys[kid]
	s.mu.RUnlock()
	return rec, ok
}

// MarshalJWKS renders proof keys as a JWKS document for publication
// (e.g. /.well-known/jwks.json). Private material is never included.
func MarshalJWKS(keys ...ProofKey) ([]byte, error) {
	doc := struct {
		Keys []JWK `json:"keys"`
	}{}
	for _, k := range keys {
		pub := k.Public
		if pub == nil && k.Private != nil {
			pub = k.Private.Public()
		}
		jwk, err := JWKFromPublicKey(k.ID, pub)
		if err != nil {
			return nil, err
		}
		doc.Keys = append(doc.Keys, jwk)
	}
	return json.Marshal(doc)
}

// JWTClaims is the verified claim set. Raw holds all claims for
// application use; the typed fields are the mandatory ones.
type JWTClaims struct {
	Issuer    string
	Subject   string
	Audience  []string
	ExpiresAt time.Time
	IssuedAt  time.Time
	NotBefore time.Time
	JTI       string
	CnfJKT    string // cnf.jkt DPoP thumbprint, if present
	Raw       map[string]any
}

// JWTVerifyOptions: Issuer and Audience are mandatory expectations
// (empty = reject everything, fail closed). MaxLifetime defaults 1h;
// sender-constrained access tokens should set ~5m.
type JWTVerifyOptions struct {
	Issuer      string
	Audience    string
	MaxLifetime time.Duration
	ClockSkew   time.Duration
	Now         func() time.Time
}

func (o JWTVerifyOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

type jwtHeader struct {
	Alg  string   `json:"alg"`
	Typ  string   `json:"typ"`
	Kid  string   `json:"kid"`
	JWK  *JWK     `json:"jwk"`
	Crit []string `json:"crit"`
}

func splitJWT(token string) (header, payload, signature []byte, signingInput string, err error) {
	if len(token) == 0 || len(token) > 16384 {
		return nil, nil, nil, "", ErrProofInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, nil, "", ErrProofInvalid
	}
	decode := func(s string) ([]byte, error) {
		if s == "" || len(s) > 8192 {
			return nil, ErrProofInvalid
		}
		return base64.RawURLEncoding.DecodeString(s)
	}
	if header, err = decode(parts[0]); err != nil {
		return nil, nil, nil, "", ErrProofInvalid
	}
	if payload, err = decode(parts[1]); err != nil {
		return nil, nil, nil, "", ErrProofInvalid
	}
	if signature, err = decode(parts[2]); err != nil {
		return nil, nil, nil, "", ErrProofInvalid
	}
	return header, payload, signature, parts[0] + "." + parts[1], nil
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, signingInput string, sig []byte) error {
	switch alg {
	case "EdDSA":
		key, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, []byte(signingInput), sig) {
			return ErrProofInvalid
		}
		return nil
	case "ES256":
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return ErrProofInvalid
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		digest := sha256.Sum256([]byte(signingInput))
		if !ecdsa.Verify(key, digest[:], r, s) {
			return ErrProofInvalid
		}
		return nil
	}
	return ErrProofInvalid // HS256/none/etc: never
}

func signJWS(key ProofKey, headerJSON, payloadJSON []byte) (string, error) {
	alg := map[string]string{ProofAlgEd25519: "EdDSA", ProofAlgES256: "ES256"}[key.Alg]
	if alg == "" {
		return "", fmt.Errorf("vayu: unsupported proof algorithm %q", key.Alg)
	}
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	// EdDSA signs the input directly; ES256 is raw R||S over
	// SHA-256(input). Both are exactly ProofKey.sign.
	sig, err := key.sign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// SignJWT mints an asymmetric JWT (iss/aud/exp/iat/jti mandatory in
// claims; the signer refuses to mint tokens its own verifier would
// reject). Intended for issuers/tests; resource servers only verify.
func SignJWT(key ProofKey, claims map[string]any) (string, error) {
	if err := key.validate(true); err != nil {
		return "", err
	}
	for _, required := range []string{"iss", "aud", "exp", "iat", "jti"} {
		if _, ok := claims[required]; !ok {
			return "", fmt.Errorf("vayu: JWT claim %q is mandatory", required)
		}
	}
	alg := map[string]string{ProofAlgEd25519: "EdDSA", ProofAlgES256: "ES256"}[key.Alg]
	header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": key.ID})
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return signJWS(key, header, payload)
}

func claimString(raw map[string]any, name string) (string, bool) {
	v, ok := raw[name].(string)
	return v, ok && v != ""
}

func claimTime(raw map[string]any, name string) (time.Time, bool) {
	v, ok := raw[name].(float64)
	if !ok || v <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(v), 0), true
}

// VerifyJWT verifies an asymmetric JWT against a JWKS. Mandatory:
// kid resolving in the set, alg matching the key record (EdDSA/ES256
// only), iss/aud matching expectations, exp/iat/jti present, lifetime
// bounded, nbf honoured. crit extensions are rejected (none are
// understood, so none may be marked critical).
func VerifyJWT(token string, keys *JWKS, opts JWTVerifyOptions) (JWTClaims, error) {
	var out JWTClaims
	if keys == nil || opts.Issuer == "" || opts.Audience == "" {
		return out, errors.New("vayu: JWT verification needs JWKS, issuer, and audience (fail closed)")
	}
	headerRaw, payloadRaw, sig, input, err := splitJWT(token)
	if err != nil {
		return out, err
	}
	var header jwtHeader
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return out, ErrProofInvalid
	}
	if len(header.Crit) > 0 || header.JWK != nil {
		return out, ErrProofInvalid // embedded keys / crit: never trust
	}
	if header.Typ != "" && !strings.EqualFold(header.Typ, "JWT") && !strings.EqualFold(header.Typ, "at+jwt") {
		return out, ErrProofInvalid
	}
	if header.Kid == "" {
		return out, ErrProofInvalid
	}
	rec, ok := keys.lookup(header.Kid)
	if !ok {
		return out, fmt.Errorf("vayu: unknown JWT kid %q", header.Kid)
	}
	if header.Alg != rec.alg {
		return out, ErrProofInvalid // algorithm from key record
	}
	if err := verifyJWSSignature(rec.alg, rec.pub, input, sig); err != nil {
		return out, err
	}
	var raw map[string]any
	if err := json.Unmarshal(payloadRaw, &raw); err != nil {
		return out, ErrProofInvalid
	}
	iss, ok1 := claimString(raw, "iss")
	jti, ok2 := claimString(raw, "jti")
	exp, ok3 := claimTime(raw, "exp")
	iat, ok4 := claimTime(raw, "iat")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return out, errors.New("vayu: JWT missing mandatory iss/exp/iat/jti")
	}
	var audiences []string
	switch aud := raw["aud"].(type) {
	case string:
		audiences = []string{aud}
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok {
				audiences = append(audiences, s)
			}
		}
	}
	if len(audiences) == 0 {
		return out, errors.New("vayu: JWT missing mandatory aud")
	}
	if iss != opts.Issuer {
		return out, errors.New("vayu: JWT issuer mismatch")
	}
	audOK := false
	for _, a := range audiences {
		if a == opts.Audience {
			audOK = true
		}
	}
	if !audOK {
		return out, errors.New("vayu: JWT audience mismatch")
	}
	maxLifetime := opts.MaxLifetime
	if maxLifetime <= 0 {
		maxLifetime = time.Hour
	}
	if !exp.After(iat) || exp.Sub(iat) > maxLifetime {
		return out, errors.New("vayu: JWT lifetime invalid or too long")
	}
	skew := opts.ClockSkew
	if skew <= 0 {
		skew = 30 * time.Second
	}
	now := opts.now()
	if now.After(exp.Add(skew)) || now.Before(iat.Add(-skew)) {
		return out, ErrProofExpired
	}
	out = JWTClaims{Issuer: iss, Audience: audiences, ExpiresAt: exp, IssuedAt: iat, JTI: jti, Raw: raw}
	out.Subject, _ = claimString(raw, "sub")
	if nbf, ok := claimTime(raw, "nbf"); ok {
		out.NotBefore = nbf
		if now.Before(nbf.Add(-skew)) {
			return JWTClaims{}, ErrProofExpired
		}
	}
	if cnf, ok := raw["cnf"].(map[string]any); ok {
		out.CnfJKT, _ = cnf["jkt"].(string)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// DPoP (RFC 9449)
// ---------------------------------------------------------------------------

// DPoPOptions controls DPoP proof verification.
type DPoPOptions struct {
	Method string // htm, e.g. "POST"
	URL    string // htu: absolute URL without query/fragment
	// AccessToken, if set, requires the ath claim to match its hash.
	AccessToken string
	// ExpectedThumbprint is the cnf.jkt from the access token; if
	// set, the proof key thumbprint must equal it.
	ExpectedThumbprint string
	// Nonce, if set, is the server-issued nonce the proof must carry.
	Nonce  string
	Replay *ReplayCache  // required (fail closed)
	MaxAge time.Duration // default 60s
	Now    func() time.Time
}

// DPoPResult is a verified DPoP proof.
type DPoPResult struct {
	Thumbprint string
	JTI        string
	IssuedAt   time.Time
	PublicKey  crypto.PublicKey
}

// VerifyDPoP verifies a DPoP proof JWT: typ dpop+jwt, embedded public
// jwk (no private material), alg EdDSA/ES256 matching the key, htm/htu
// binding, iat freshness, jti replay (scoped by thumbprint), ath and
// cnf.jkt binding when supplied, server nonce when issued.
func VerifyDPoP(proof string, opts DPoPOptions) (DPoPResult, error) {
	var out DPoPResult
	if opts.Replay == nil {
		return out, errors.New("vayu: DPoP replay cache required (fail closed)")
	}
	if opts.Method == "" || opts.URL == "" {
		return out, errors.New("vayu: DPoP verification needs method and URL")
	}
	headerRaw, payloadRaw, sig, input, err := splitJWT(proof)
	if err != nil {
		return out, err
	}
	var header jwtHeader
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return out, ErrProofInvalid
	}
	if header.Typ != "dpop+jwt" || header.JWK == nil || len(header.Crit) > 0 {
		return out, ErrProofInvalid
	}
	pub, alg, err := header.JWK.PublicKey()
	if err != nil {
		return out, err
	}
	if header.Alg != alg {
		return out, ErrProofInvalid
	}
	if err := verifyJWSSignature(alg, pub, input, sig); err != nil {
		return out, err
	}
	thumb, err := JWKThumbprint(pub)
	if err != nil {
		return out, err
	}
	if opts.ExpectedThumbprint != "" &&
		subtle.ConstantTimeCompare([]byte(thumb), []byte(opts.ExpectedThumbprint)) != 1 {
		return out, errors.New("vayu: DPoP key thumbprint does not match cnf.jkt")
	}
	var raw map[string]any
	if err := json.Unmarshal(payloadRaw, &raw); err != nil {
		return out, ErrProofInvalid
	}
	htm, ok1 := claimString(raw, "htm")
	htu, ok2 := claimString(raw, "htu")
	jti, ok3 := claimString(raw, "jti")
	iat, ok4 := claimTime(raw, "iat")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return out, errors.New("vayu: DPoP proof missing htm/htu/iat/jti")
	}
	if !strings.EqualFold(htm, opts.Method) {
		return out, errors.New("vayu: DPoP htm mismatch")
	}
	if normalizeHTU(htu) != normalizeHTU(opts.URL) {
		return out, errors.New("vayu: DPoP htu mismatch")
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = 60 * time.Second
	}
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	if now.Sub(iat) > maxAge || iat.Sub(now) > 30*time.Second {
		return out, ErrProofExpired
	}
	if opts.AccessToken != "" {
		ath, ok := claimString(raw, "ath")
		sum := sha256.Sum256([]byte(opts.AccessToken))
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		if !ok || subtle.ConstantTimeCompare([]byte(ath), []byte(want)) != 1 {
			return out, errors.New("vayu: DPoP ath mismatch")
		}
	}
	if opts.Nonce != "" {
		nonce, ok := claimString(raw, "nonce")
		if !ok || subtle.ConstantTimeCompare([]byte(nonce), []byte(opts.Nonce)) != 1 {
			return out, errors.New("vayu: DPoP nonce mismatch")
		}
	}
	if err := opts.Replay.CheckAndRecord("dpop:"+thumb, jti, iat.Add(maxAge)); err != nil {
		return out, err
	}
	return DPoPResult{Thumbprint: thumb, JTI: jti, IssuedAt: iat, PublicKey: pub}, nil
}

func normalizeHTU(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.RawQuery, u.Fragment = "", ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// SignDPoP creates a DPoP proof (client side / tests). accessToken and
// nonce may be empty.
func SignDPoP(key ProofKey, method, rawURL, accessToken, nonce string) (string, error) {
	if err := key.validate(true); err != nil {
		return "", err
	}
	pub := key.Public
	if pub == nil {
		pub = key.Private.Public()
	}
	jwk, err := JWKFromPublicKey("", pub)
	if err != nil {
		return "", err
	}
	jwk.Kid, jwk.Use = "", ""
	alg := map[string]string{ProofAlgEd25519: "EdDSA", ProofAlgES256: "ES256"}[key.Alg]
	header, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": jwk})
	jtiRaw := make([]byte, 16)
	if _, err := rand.Read(jtiRaw); err != nil {
		return "", err
	}
	claims := map[string]any{
		"htm": strings.ToUpper(method), "htu": normalizeHTU(rawURL),
		"iat": time.Now().Unix(), "jti": hex.EncodeToString(jtiRaw),
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	payload, _ := json.Marshal(claims)
	return signJWS(key, header, payload)
}

// DPoPNonceChallenge is a server nonce challenge (RFC 9449 §8): set
// DPoP-Nonce and WWW-Authenticate on a 401, remember the nonce
// (short-lived, client-scoped), and require it via DPoPOptions.Nonce
// on retry. Nonce storage/expiry is the caller's (replay cache can
// hold it, but a dedicated short-TTL map is typical).
type DPoPNonceChallenge struct {
	Nonce           string
	Header          string // DPoP-Nonce value
	WWWAuthenticate string
}

// NewDPoPNonceChallenge generates a fresh nonce challenge.
func NewDPoPNonceChallenge() (DPoPNonceChallenge, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return DPoPNonceChallenge{}, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	return DPoPNonceChallenge{
		Nonce:           nonce,
		Header:          nonce,
		WWWAuthenticate: `DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"`,
	}, nil
}
