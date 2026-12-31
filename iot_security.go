package vayu

// Kavach P5 IoT surfaces. Opt-in only.
//
// Honest labels:
//   - DTLS ECDHE-PSK forward secrecy is implemented in protocols/dtls
//     (TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, 0xC037, RFC 5489, P-256)
//     behind Config.EnableECDHEPSK / RequireECDHEPSK; peer identity is
//     propagated via PeerIdentity (see dtls.go ServeCoAPDTLSPSKPeer).
//     DTLS 1.3 is NOT implemented.
//   - CoAP dedup + per-peer rate limiting: CoAPGuard below. It caches
//     the response for a (peer, message ID) pair inside the dedup
//     window and replays it without re-executing the handler.
//   - OSCORE: stdlib has no AES-CCM, so this is an AES-128-GCM
//     OSCORE-shaped context (sender/recipient IDs, sequence numbers,
//     replay window, HKDF key derivation). It is NOT RFC 8613 wire
//     compatible and must not be presented as OSCORE interop.
//   - EDHOC (RFC 9528): interface + labelled blocked. A verifiable
//     EDHOC needs COSE_Sign1/Encrypt0 and RFC test-vector validation
//     that this change does not claim; NewEDHOCSession fails closed.
//   - TEE attestation-bound key release: interface + TPM quote hook
//     types only, unproven without hardware. No key is released by
//     anything in this file.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// PeerIdentity is the authenticated identity of a DTLS/CoAP peer,
// propagated to handlers (the pre-Kavach CoAP handler saw only a path
// and payload, so authorization per device was impossible).
type PeerIdentity struct {
	Identity      string // PSK identity (empty in certificate mode)
	RemoteAddr    string
	CipherSuite   uint16
	ForwardSecret bool   // ECDHE was negotiated
	CertSubject   string // certificate mode subject, when known
}

type peerIdentityCtxKey struct{}

// WithPeerIdentity attaches peer identity to a context.Context.
func WithPeerIdentity(ctx context.Context, p PeerIdentity) context.Context {
	return context.WithValue(ctx, peerIdentityCtxKey{}, p)
}

// PeerIdentityFromContext extracts peer identity, if present.
func PeerIdentityFromContext(ctx context.Context) (PeerIdentity, bool) {
	p, ok := ctx.Value(peerIdentityCtxKey{}).(PeerIdentity)
	return p, ok
}

// SetPeerIdentity records peer identity on a request Ctx (Ext +
// context), for handlers reached via a peer-aware transport.
func SetPeerIdentity(c Ctx, p PeerIdentity) {
	c.SetExt("kavach.peer", p)
	c.SetContext(WithPeerIdentity(c.Context(), p))
}

// PeerIdentityFromCtx reads peer identity recorded by SetPeerIdentity.
func PeerIdentityFromCtx(c Ctx) (PeerIdentity, bool) {
	if p, ok := c.Ext("kavach.peer").(PeerIdentity); ok {
		return p, true
	}
	return PeerIdentityFromContext(c.Context())
}

// CoAPGuardRequest is the transport-neutral view CoAPGuard needs
// (mirrors protocols/coap.Request without coupling the lite build).
type CoAPGuardRequest struct {
	Type  byte // 0 CON, 1 NON
	Code  byte
	MID   [2]byte
	Token []byte
	Path  string
}

// CoAPGuardConfig configures dedup + rate limiting. Every parameter is
// configurable; zero values select the documented defaults.
type CoAPGuardConfig struct {
	DedupWindow time.Duration // default 247s (RFC 7252 EXCHANGE_LIFETIME)
	MaxEntries  int           // dedup cache bound; default 100000
	RatePerSec  float64       // per-peer token refill; default 10; <0 disables
	Burst       float64       // per-peer burst; default = RatePerSec
	MaxPeers    int           // rate-limiter peer bound; default 100000
	Sink        SecurityEventSink
}

type coapDedupEntry struct {
	resp    []byte
	code    byte
	expires time.Time
}

type coapBucket struct {
	tokens float64
	last   time.Time
}

// CoAPGuard provides message-ID dedup (with cached-response replay)
// and per-peer rate limiting for CoAP handlers.
type CoAPGuard struct {
	mu      sync.Mutex
	cfg     CoAPGuardConfig
	entries map[string]coapDedupEntry
	buckets map[string]*coapBucket
}

func NewCoAPGuard(cfg CoAPGuardConfig) *CoAPGuard {
	if cfg.DedupWindow <= 0 {
		cfg.DedupWindow = 247 * time.Second
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 100000
	}
	if cfg.RatePerSec == 0 {
		cfg.RatePerSec = 10
	}
	if cfg.Burst <= 0 {
		cfg.Burst = cfg.RatePerSec
	}
	if cfg.MaxPeers <= 0 {
		cfg.MaxPeers = 100000
	}
	return &CoAPGuard{cfg: cfg, entries: map[string]coapDedupEntry{}, buckets: map[string]*coapBucket{}}
}

var ErrCoAPRateLimited = errors.New("vayu: CoAP peer rate limited")

// Process runs handle at most once per (peer, MID) inside the dedup
// window; duplicates replay the cached response (executed=false).
// Rate-limited peers get ErrCoAPRateLimited and handle is not run;
// duplicates are answered from cache without consuming rate budget
// (retransmissions are not new work).
func (g *CoAPGuard) Process(peer string, req CoAPGuardRequest, handle func() ([]byte, byte)) (resp []byte, code byte, executed bool, err error) {
	key := peer + "\x00" + string(req.MID[:])
	now := time.Now()
	g.mu.Lock()
	if e, ok := g.entries[key]; ok && now.Before(e.expires) {
		g.mu.Unlock()
		return append([]byte{}, e.resp...), e.code, false, nil
	}
	if g.cfg.RatePerSec > 0 {
		b := g.buckets[peer]
		if b == nil {
			if len(g.buckets) >= g.cfg.MaxPeers {
				g.mu.Unlock()
				return nil, 0xA3, false, ErrCoAPRateLimited // 5.03
			}
			b = &coapBucket{tokens: g.cfg.Burst, last: now}
			g.buckets[peer] = b
		}
		b.tokens += now.Sub(b.last).Seconds() * g.cfg.RatePerSec
		if b.tokens > g.cfg.Burst {
			b.tokens = g.cfg.Burst
		}
		b.last = now
		if b.tokens < 1 {
			g.mu.Unlock()
			if g.cfg.Sink != nil {
				_ = g.cfg.Sink.AppendSecurityEvent(SecurityEvent{Kind: "coap.ratelimit", Subject: peer})
			}
			return nil, 0xA3, false, ErrCoAPRateLimited
		}
		b.tokens--
	}
	g.mu.Unlock()

	resp, code = handle()

	g.mu.Lock()
	if len(g.entries) >= g.cfg.MaxEntries {
		for k, e := range g.entries {
			if !now.Before(e.expires) {
				delete(g.entries, k)
			}
		}
	}
	if len(g.entries) < g.cfg.MaxEntries {
		g.entries[key] = coapDedupEntry{resp: append([]byte{}, resp...), code: code, expires: now.Add(g.cfg.DedupWindow)}
	}
	g.mu.Unlock()
	return resp, code, true, nil
}

// CoAPPeerHandler is a CoAP handler that receives the authenticated
// peer identity.
type CoAPPeerHandler func(peer PeerIdentity, req *CoAPGuardRequest, payload []byte) ([]byte, byte)

// GuardedCoAPPeerHandler wraps a peer handler with dedup + rate limit.
// Rate-limited requests are answered 5.03 without executing.
func GuardedCoAPPeerHandler(guard *CoAPGuard, handler CoAPPeerHandler) CoAPPeerHandler {
	return func(peer PeerIdentity, req *CoAPGuardRequest, payload []byte) ([]byte, byte) {
		peerKey := peer.Identity
		if peerKey == "" {
			peerKey = peer.RemoteAddr
		}
		resp, code, _, err := guard.Process(peerKey, *req, func() ([]byte, byte) {
			return handler(peer, req, payload)
		})
		if err != nil {
			return nil, 0xA3 // 5.03 Service Unavailable
		}
		return resp, code
	}
}

// ================= OSCORE-shaped context (AES-GCM, non-standard) =================

// OSCOREContext is an OSCORE-shaped object-security context using
// AES-128-GCM because the Go stdlib has no AES-CCM. Labelled
// non-standard: NOT RFC 8613 wire compatible (different AEAD, no CoAP
// OSCORE option encoding, simplified key derivation info).
//
// Wire form: kidLen(1) || senderID || seq(5, BE) || AES-GCM ciphertext
// (nonce = commonIV XOR (senderID padded || seq), AAD = header bytes).
type OSCOREContext struct {
	mu           sync.Mutex
	senderID     []byte
	recipientID  []byte
	senderKey    []byte
	recipientKey []byte
	commonIV     []byte
	seq          uint64
	recvMax      uint64
	recvWin      uint64
	recvInit     bool
}

// OSCOREConfig derives an OSCOREContext from a master secret/salt
// (e.g. from EDHOC, once EDHOC is unblocked, or provisioned).
type OSCOREConfig struct {
	MasterSecret []byte
	MasterSalt   []byte
	SenderID     []byte
	RecipientID  []byte
}

func oscoreDerive(secret, salt, id []byte, what string, length int) []byte {
	info := append(append(append([]byte("vayu-oscore-gcm-v1|"), what...), '|'), id...)
	return hkdfSHA256(secret, salt, info, length)
}

func NewOSCOREContext(cfg OSCOREConfig) (*OSCOREContext, error) {
	if len(cfg.MasterSecret) < 16 {
		return nil, errors.New("vayu: OSCORE master secret must be at least 16 bytes")
	}
	if len(cfg.SenderID) == 0 || len(cfg.SenderID) > 8 || len(cfg.RecipientID) == 0 || len(cfg.RecipientID) > 8 {
		return nil, errors.New("vayu: OSCORE sender/recipient IDs must be 1-8 bytes")
	}
	return &OSCOREContext{
		senderID:     append([]byte{}, cfg.SenderID...),
		recipientID:  append([]byte{}, cfg.RecipientID...),
		senderKey:    oscoreDerive(cfg.MasterSecret, cfg.MasterSalt, cfg.SenderID, "key", 16),
		recipientKey: oscoreDerive(cfg.MasterSecret, cfg.MasterSalt, cfg.RecipientID, "key", 16),
		commonIV:     oscoreDerive(cfg.MasterSecret, cfg.MasterSalt, nil, "iv", 12),
	}, nil
}

func (c *OSCOREContext) nonce(id []byte, seq uint64) []byte {
	nonce := append([]byte{}, c.commonIV...)
	// XOR sender ID (right-aligned in first 7 bytes) and 5-byte seq.
	for i, b := range id {
		nonce[7-len(id)+i] ^= b
	}
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 5; i++ {
		nonce[7+i] ^= seqBytes[3+i]
	}
	return nonce
}

func oscoreAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Protect encrypts plaintext for the recipient.
func (c *OSCOREContext) Protect(plaintext, externalAAD []byte) ([]byte, error) {
	c.mu.Lock()
	seq := c.seq
	c.seq++
	c.mu.Unlock()
	if seq >= 1<<40 {
		return nil, errors.New("vayu: OSCORE sequence space exhausted; rekey")
	}
	header := []byte{byte(len(c.senderID))}
	header = append(header, c.senderID...)
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	header = append(header, seqBytes[3:]...)
	aead, err := oscoreAEAD(c.senderKey)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, header...), externalAAD...)
	return append(header, aead.Seal(nil, c.nonce(c.senderID, seq), plaintext, aad)...), nil
}

// Unprotect decrypts and replay-checks a protected message from the
// configured recipient (peer) ID.
func (c *OSCOREContext) Unprotect(msg, externalAAD []byte) ([]byte, error) {
	if len(msg) < 1 {
		return nil, errors.New("vayu: OSCORE message too short")
	}
	kidLen := int(msg[0])
	if len(msg) < 1+kidLen+5+16 {
		return nil, errors.New("vayu: OSCORE message too short")
	}
	kid := msg[1 : 1+kidLen]
	if string(kid) != string(c.recipientID) {
		return nil, fmt.Errorf("vayu: OSCORE unknown sender id %x", kid)
	}
	header := msg[:1+kidLen+5]
	var seqBytes [8]byte
	copy(seqBytes[3:], msg[1+kidLen:1+kidLen+5])
	seq := binary.BigEndian.Uint64(seqBytes[:])
	aead, err := oscoreAEAD(c.recipientKey)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, header...), externalAAD...)
	plain, err := aead.Open(nil, c.nonce(kid, seq), msg[1+kidLen+5:], aad)
	if err != nil {
		return nil, fmt.Errorf("vayu: OSCORE unprotect failed: %w", err)
	}
	// Replay window (64) advanced only after authentication.
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.recvInit {
		c.recvInit, c.recvMax, c.recvWin = true, seq, 1
		return plain, nil
	}
	if seq > c.recvMax {
		shift := seq - c.recvMax
		if shift >= 64 {
			c.recvWin = 1
		} else {
			c.recvWin = c.recvWin<<shift | 1
		}
		c.recvMax = seq
		return plain, nil
	}
	diff := c.recvMax - seq
	if diff >= 64 || c.recvWin&(1<<diff) != 0 {
		return nil, errors.New("vayu: OSCORE replayed message")
	}
	c.recvWin |= 1 << diff
	return plain, nil
}

// ================= EDHOC (labelled blocked) =================

// EDHOCSession is the intended EDHOC (RFC 9528) session surface:
// exchange EDHOC messages, then derive an OSCORE context.
type EDHOCSession interface {
	Exchange(msg []byte) (reply []byte, done bool, err error)
	OSCOREContext() (*OSCOREContext, error)
}

// ErrEDHOCBlocked: EDHOC is not implemented in this change. A
// verifiable implementation requires COSE_Sign1/Encrypt0, credential
// handling and RFC 9528 test-vector validation; shipping an
// unverified handshake for device onboarding would be worse than
// failing closed. Use DTLS ECDHE-PSK meanwhile.
var ErrEDHOCBlocked = errors.New("vayu: EDHOC blocked: not implemented/verifiable in this build (use DTLS ECDHE-PSK)")

// EDHOCConfig is the intended configuration shape.
type EDHOCConfig struct {
	OwnCredential  []byte // COSE credential (cert / raw public key)
	PrivateKey     any    // signing key matching OwnCredential
	PeerCredential []byte
}

func NewEDHOCSession(cfg EDHOCConfig) (EDHOCSession, error) {
	return nil, ErrEDHOCBlocked
}

// ================= TEE attestation-bound key release (hooks only) =================

// TPMQuote is a TPM 2.0 quote as presented for key release. Types
// only: parsing/verification of TPMS_ATTEST structures is not
// implemented and is unproven without hardware.
type TPMQuote struct {
	Quote     []byte         // TPMS_ATTEST bytes
	Signature []byte         // AK signature over Quote
	AKPublic  []byte         // attestation key public area / SPKI
	PCRs      map[int][]byte // PCR index -> digest claimed
	Nonce     []byte         // verifier nonce bound into the quote
}

// AttestationEvidence is generic TEE evidence (TPM quote, SEV-SNP /
// TDX report, ...). Platform names the evidence format.
type AttestationEvidence struct {
	Platform string // "tpm2", "sev-snp", "tdx", ...
	Quote    *TPMQuote
	Report   []byte
}

// TPMQuoteVerifier is the hook a hardware-backed verifier implements.
type TPMQuoteVerifier func(ctx context.Context, q *TPMQuote, expectedNonce []byte) error

// AttestationVerifier verifies evidence against a policy (measurements,
// firmware, nonce freshness).
type AttestationVerifier interface {
	Verify(ctx context.Context, ev AttestationEvidence, expectedNonce []byte) error
}

// KeyReleasePolicy binds a key to acceptable measurements.
type KeyReleasePolicy struct {
	KeyID        string
	Measurements map[string][]byte // name/PCR -> expected digest
	MaxAge       time.Duration
}

// AttestationBoundKeyReleaser releases a key only to a verified TEE.
// Interface only in this build: no implementation ships, and none
// should be trusted until proven against real hardware quotes.
type AttestationBoundKeyReleaser interface {
	ReleaseKey(ctx context.Context, policy KeyReleasePolicy, ev AttestationEvidence) ([]byte, error)
}

// ErrTEEUnproven marks the absence of a hardware-proven implementation.
var ErrTEEUnproven = errors.New("vayu: TEE attestation-bound key release unproven without hardware; no implementation in this build")
