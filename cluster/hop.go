package cluster

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// Kavach cluster hop proof (v7.3.0): X-Vayu-Hop / X-Vayu-Fence are
// only trusted when covered by a signed proof over
// method|path|sha256(body)|timestamp|nonce|hop|fence. Without a
// valid proof any client could spoof hop counts (loop bypass) or
// fence tokens (stale-owner writes). Proofs are HMAC-SHA256 with a
// shared secret or Ed25519 with a signing key; receivers verify
// with the secret or the public key, enforce a replay window, and
// remember nonces inside it.

const (
	HeaderHopProof = "X-Vayu-Hop-Proof"
	HeaderHopTS    = "X-Vayu-Hop-Ts"
	HeaderHopNonce = "X-Vayu-Hop-Nonce"
	HeaderHopAlg   = "X-Vayu-Hop-Alg"
)

var (
	ErrHopProof     = errors.New("cluster: invalid hop proof")
	ErrHopReplay    = errors.New("cluster: hop proof replay")
	ErrHopPlaintext = errors.New("cluster: signed forwarding requires https target (or explicit AllowPlaintext)")
	ErrHopSpoof     = errors.New("cluster: hop/fence headers without valid proof")
)

const defaultReplayWindow = 5 * time.Minute

// HopConfig configures signing (Forwarder) and verification
// (HopGuard). Set Secret (HMAC) or SigningKey/VerifyKey (Ed25519).
type HopConfig struct {
	Secret     []byte
	SigningKey ed25519.PrivateKey
	VerifyKey  ed25519.PublicKey
	// RequireProof rejects requests with no proof at all (receiver).
	RequireProof bool
	// AllowPlaintext permits signed forwarding to http:// targets.
	// Default false: a secret/key implies TLS, otherwise proofs and
	// bodies travel in cleartext. Set only on a trusted private
	// network (e.g. WireGuard) — documented, explicit.
	AllowPlaintext bool
	// ForwardCredentials keeps Authorization/Cookie when forwarding.
	// Default false: caller credentials never cross to a peer.
	ForwardCredentials bool
	// ReplayWindow bounds timestamp skew and nonce memory. 0 = 5m.
	ReplayWindow time.Duration
}

func (c HopConfig) window() time.Duration {
	if c.ReplayWindow <= 0 {
		return defaultReplayWindow
	}
	return c.ReplayWindow
}

func (c HopConfig) signing() bool { return len(c.Secret) > 0 || len(c.SigningKey) > 0 }

func hopCanonical(method, path string, body []byte, ts int64, nonce string, hops int, fence uint64) string {
	sum := sha256.Sum256(body)
	return strings.Join([]string{
		strings.ToUpper(method), path, hex.EncodeToString(sum[:]),
		strconv.FormatInt(ts, 10), nonce,
		strconv.Itoa(hops), strconv.FormatUint(fence, 10),
	}, "\n")
}

// signHop returns proof headers for one forwarded request.
func (c HopConfig) signHop(method, path string, body []byte, hops int, fence uint64, now time.Time) (map[string][]string, error) {
	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nb[:])
	ts := now.Unix()
	msg := hopCanonical(method, path, body, ts, nonce, hops, fence)
	h := map[string][]string{
		HeaderHopTS:    {strconv.FormatInt(ts, 10)},
		HeaderHopNonce: {nonce},
	}
	switch {
	case len(c.SigningKey) > 0:
		h[HeaderHopAlg] = []string{"ed25519"}
		h[HeaderHopProof] = []string{base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.SigningKey, []byte(msg)))}
	case len(c.Secret) > 0:
		mac := hmac.New(sha256.New, c.Secret)
		mac.Write([]byte(msg))
		h[HeaderHopAlg] = []string{"hmac-sha256"}
		h[HeaderHopProof] = []string{hex.EncodeToString(mac.Sum(nil))}
	default:
		return nil, ErrHopProof
	}
	return h, nil
}

// HopProof is a verified hop claim.
type HopProof struct {
	Hops  int
	Fence uint64
}

// hopVerifier holds replay state. One per HopGuard/Forwarder.
type hopVerifier struct {
	cfg  HopConfig
	mu   sync.Mutex
	seen map[string]time.Time // nonce -> expiry
}

func newHopVerifier(cfg HopConfig) *hopVerifier {
	return &hopVerifier{cfg: cfg, seen: map[string]time.Time{}}
}

// verify checks proof headers on c. present=false means no hop
// headers at all (a direct client request, hops=0).
func (v *hopVerifier) verify(c vayu.Ctx, now time.Time) (proof HopProof, present bool, err error) {
	hopRaw, fenceRaw := c.Get(HeaderHop), c.Get(HeaderFence)
	proofRaw := c.Get(HeaderHopProof)
	if hopRaw == "" && fenceRaw == "" && proofRaw == "" {
		if v.cfg.RequireProof {
			return proof, false, ErrHopSpoof
		}
		return proof, false, nil
	}
	present = true
	if proofRaw == "" || (!v.cfg.signing() && len(v.cfg.VerifyKey) == 0) {
		return proof, true, ErrHopSpoof
	}
	hops, err1 := strconv.Atoi(hopRaw)
	fence, err2 := strconv.ParseUint(fenceRaw, 10, 64)
	if fenceRaw == "" {
		fence, err2 = 0, nil
	}
	ts, err3 := strconv.ParseInt(c.Get(HeaderHopTS), 10, 64)
	nonce := c.Get(HeaderHopNonce)
	if err1 != nil || err2 != nil || err3 != nil || nonce == "" || hops < 0 {
		return proof, true, ErrHopProof
	}
	skew := now.Sub(time.Unix(ts, 0))
	if skew < -v.cfg.window() || skew > v.cfg.window() {
		return proof, true, fmt.Errorf("%w: timestamp outside replay window", ErrHopProof)
	}
	msg := hopCanonical(c.Method(), c.Path(), c.Body(), ts, nonce, hops, fence)
	switch c.Get(HeaderHopAlg) {
	case "ed25519":
		key := v.cfg.VerifyKey
		if len(key) == 0 && len(v.cfg.SigningKey) > 0 {
			key = v.cfg.SigningKey.Public().(ed25519.PublicKey)
		}
		sig, derr := base64.RawURLEncoding.DecodeString(proofRaw)
		if len(key) == 0 || derr != nil || !ed25519.Verify(key, []byte(msg), sig) {
			return proof, true, ErrHopProof
		}
	case "hmac-sha256":
		if len(v.cfg.Secret) == 0 {
			return proof, true, ErrHopProof
		}
		mac := hmac.New(sha256.New, v.cfg.Secret)
		mac.Write([]byte(msg))
		want := hex.EncodeToString(mac.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(proofRaw)), []byte(want)) != 1 {
			return proof, true, ErrHopProof
		}
	default:
		return proof, true, ErrHopProof
	}
	// Replay: nonce single-use inside the window.
	v.mu.Lock()
	for n, exp := range v.seen {
		if now.After(exp) {
			delete(v.seen, n)
		}
	}
	if _, dup := v.seen[nonce]; dup {
		v.mu.Unlock()
		return proof, true, ErrHopReplay
	}
	v.seen[nonce] = now.Add(v.cfg.window())
	v.mu.Unlock()
	return HopProof{Hops: hops, Fence: fence}, true, nil
}

// HopGuard is receiver middleware: hop/fence headers are accepted
// only with a valid signed proof; spoofed or replayed proofs are
// rejected 403. Verified claims are available via TrustedHop.
// With RequireProof, direct (proof-less) requests are also refused
// — use on peer-only listeners/routes.
func HopGuard(cfg HopConfig) vayu.Middleware {
	v := newHopVerifier(cfg)
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			proof, present, err := v.verify(c, time.Now())
			if err != nil {
				return vayu.Err(403, err.Error())
			}
			if present {
				c.Locals("vayu.cluster.hop", proof)
			}
			return next(c)
		}
	}
}

// TrustedHop returns verified hop/fence claims set by HopGuard.
// ok=false means no verified proof — never trust the raw headers.
func TrustedHop(c vayu.Ctx) (HopProof, bool) {
	p, ok := c.Locals("vayu.cluster.hop").(HopProof)
	return p, ok
}
