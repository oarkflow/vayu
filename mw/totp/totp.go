// Package totp implements RFC 6238 TOTP with one-time use and attempt
// rate limiting. A code that verifies once can never verify again for
// the same secret, even inside its validity window.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

func TOTPSecret() string {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		panic("totp: crypto/rand unavailable: " + err.Error())
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

func decodeSecret(secret string) ([]byte, bool) {
	s := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(strings.TrimSpace(secret)))
	if s == "" {
		return nil, false
	}
	if pad := len(s) % 8; pad != 0 {
		s += strings.Repeat("=", 8-pad)
	}
	key, err := base32.StdEncoding.DecodeString(s)
	if err != nil || len(key) < 10 { // <80-bit secret: refuse
		return nil, false
	}
	return key, true
}

func codeForCounter(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000)
}

// TOTPCode returns the current code for secret ("" if secret invalid).
// For provisioning/tests; verification must go through a Verifier.
func TOTPCode(secret string) string {
	key, ok := decodeSecret(secret)
	if !ok {
		return ""
	}
	return codeForCounter(key, uint64(time.Now().Unix()/30))
}

// Config configures a Verifier. Zero values get safe defaults.
type Config struct {
	Window int // steps either side of now (default 1, max 2)
	// MaxFailures per secret per AttemptWindow before further attempts
	// are refused (default 10; negative disables the built-in limiter —
	// only do that if RateLimit or an outer limiter covers it).
	MaxFailures   int
	AttemptWindow time.Duration // default 1 minute
	// RateLimit, if set, is consulted before each attempt with a hash of
	// the secret (never the secret itself); returning false refuses.
	RateLimit func(secretHash string) bool
	MaxUsed   int // cap on remembered used codes (default 100000)
	Now       func() time.Time
}

type Option func(*Config)

func Window(v int) Option                  { return func(c *Config) { c.Window = v } }
func MaxFailures(v int) Option             { return func(c *Config) { c.MaxFailures = v } }
func AttemptWindow(v time.Duration) Option { return func(c *Config) { c.AttemptWindow = v } }
func RateLimit(fn func(secretHash string) bool) Option {
	return func(c *Config) { c.RateLimit = fn }
}

// Verifier verifies TOTP codes with replay protection. Safe for
// concurrent use. State is in-memory: multi-instance deployments need
// sticky routing or their own shared Verifier equivalent.
type Verifier struct {
	cfg      Config
	mu       sync.Mutex
	used     map[string]time.Time // secretHash/counter -> expiry
	failures map[string][]time.Time
}

func NewVerifier(cfg Config, opts ...Option) *Verifier {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Window == 0 {
		cfg.Window = 1
	}
	if cfg.Window < 0 {
		cfg.Window = 0
	}
	if cfg.Window > 2 {
		cfg.Window = 2
	}
	if cfg.MaxFailures == 0 {
		cfg.MaxFailures = 10
	}
	if cfg.AttemptWindow <= 0 {
		cfg.AttemptWindow = time.Minute
	}
	if cfg.MaxUsed <= 0 {
		cfg.MaxUsed = 100000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Verifier{cfg: cfg, used: map[string]time.Time{}, failures: map[string][]time.Time{}}
}

func secretHash(key []byte) string {
	h := sha256.Sum256(key)
	return hex.EncodeToString(h[:16])
}

func validCodeFormat(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Verify checks code once: invalid secret, empty/malformed code,
// rate-limited, wrong, or previously-used codes all return false.
func (v *Verifier) Verify(secret, code string) bool {
	key, ok := decodeSecret(secret)
	if !ok || !validCodeFormat(code) {
		return false
	}
	sh := secretHash(key)
	if v.cfg.RateLimit != nil && !v.cfg.RateLimit(sh) {
		return false
	}
	now := v.cfg.Now()
	counter := now.Unix() / 30

	v.mu.Lock()
	defer v.mu.Unlock()
	// Prune + enforce failure limit.
	if v.cfg.MaxFailures > 0 {
		cutoff := now.Add(-v.cfg.AttemptWindow)
		kept := v.failures[sh][:0]
		for _, t := range v.failures[sh] {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		v.failures[sh] = kept
		if len(kept) >= v.cfg.MaxFailures {
			return false
		}
	}
	matched := int64(-1)
	for d := int64(-v.cfg.Window); d <= int64(v.cfg.Window); d++ {
		c := counter + d
		if c < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(codeForCounter(key, uint64(c))), []byte(code)) == 1 {
			matched = c
		}
	}
	if matched < 0 {
		if v.cfg.MaxFailures > 0 {
			v.failures[sh] = append(v.failures[sh], now)
			if len(v.failures) > v.cfg.MaxUsed {
				for k := range v.failures { // bound state
					if k != sh {
						delete(v.failures, k)
					}
				}
			}
		}
		return false
	}
	usedKey := fmt.Sprintf("%s/%d", sh, matched)
	if exp, seen := v.used[usedKey]; seen && now.Before(exp) {
		return false // replay
	}
	if len(v.used) >= v.cfg.MaxUsed {
		for k, exp := range v.used {
			if !now.Before(exp) {
				delete(v.used, k)
			}
		}
		if len(v.used) >= v.cfg.MaxUsed {
			return false // fail closed rather than forget used codes
		}
	}
	// Remember until the last window step that could accept it passes.
	v.used[usedKey] = time.Unix((matched+int64(v.cfg.Window)+1)*30, 0)
	delete(v.failures, sh)
	return true
}

var defaultVerifier = NewVerifier(Config{})

// TOTPVerify checks code with +-1 window tolerance, one-time use, and
// built-in attempt rate limiting (process-wide default Verifier).
func TOTPVerify(secret, code string) bool { return defaultVerifier.Verify(secret, code) }
