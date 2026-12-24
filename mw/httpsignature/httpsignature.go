package httpsignature

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

// Config configures request signature verification. The legacy
// signature covers "METHOD path" only and is replayable; enable
// RequireTimestamp/RequireNonce/RequireBodyDigest for the extended
// canonical string "METHOD path timestamp nonce bodyDigestHex".
type Config struct {
	base.Config
	Secret            string
	Header            string // default Signature
	TimestampHeader   string // default X-Signature-Timestamp (unix seconds)
	NonceHeader       string // default X-Signature-Nonce
	DigestHeader      string // default X-Body-Digest (hex or sha-256=base64)
	RequireTimestamp  bool
	MaxSkew           time.Duration // default 5m
	RequireNonce      bool
	NonceStore        NonceStore // default in-memory with expiry
	RequireBodyDigest bool
	Message           string
	Status            int
}

// NonceStore records seen nonces for replay protection.
type NonceStore interface {
	// SeenOrRecord returns true if nonce was already recorded.
	SeenOrRecord(nonce string, ttl time.Duration) bool
}

type memoryNonceStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewMemoryNonceStore() NonceStore {
	return &memoryNonceStore{seen: map[string]time.Time{}}
}

func (m *memoryNonceStore) SeenOrRecord(nonce string, ttl time.Duration) bool {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, exp := range m.seen {
		if now.After(exp) {
			delete(m.seen, k)
		}
	}
	if exp, ok := m.seen[nonce]; ok && now.Before(exp) {
		return true
	}
	m.seen[nonce] = now.Add(ttl)
	return false
}

type Option func(*Config)

func Secret(v string) Option               { return func(c *Config) { c.Secret = v } }
func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func RequireTimestamp(v bool) Option       { return func(c *Config) { c.RequireTimestamp = v } }
func MaxSkew(v time.Duration) Option       { return func(c *Config) { c.MaxSkew = v } }
func RequireNonce(v bool) Option           { return func(c *Config) { c.RequireNonce = v } }
func WithNonceStore(v NonceStore) Option   { return func(c *Config) { c.NonceStore = v } }
func RequireBodyDigest(v bool) Option      { return func(c *Config) { c.RequireBodyDigest = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// HTTPSignature verifies HMAC Signature header (legacy mode).
func New(secret string, opts ...Option) vayu.Middleware {
	cfg := Config{Secret: secret}
	for _, o := range opts {
		o(&cfg)
	}
	return NewWithConfig(cfg)
}

func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "Signature"
	}
	if cfg.TimestampHeader == "" {
		cfg.TimestampHeader = "X-Signature-Timestamp"
	}
	if cfg.NonceHeader == "" {
		cfg.NonceHeader = "X-Signature-Nonce"
	}
	if cfg.DigestHeader == "" {
		cfg.DigestHeader = "X-Body-Digest"
	}
	if cfg.MaxSkew == 0 {
		cfg.MaxSkew = 5 * time.Minute
	}
	if cfg.Message == "" {
		cfg.Message = "invalid signature"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	nonces := cfg.NonceStore
	if nonces == nil {
		nonces = NewMemoryNonceStore()
	}
	extended := cfg.RequireTimestamp || cfg.RequireNonce || cfg.RequireBodyDigest
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			fail := func() error { return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message)) }
			ts, nonce, digest := "", "", ""
			if cfg.RequireTimestamp {
				ts = c.Get(cfg.TimestampHeader)
				sec, err := strconv.ParseInt(ts, 10, 64)
				if err != nil {
					return fail()
				}
				skew := time.Since(time.Unix(sec, 0))
				if skew < 0 {
					skew = -skew
				}
				if skew > cfg.MaxSkew {
					return fail()
				}
			}
			if cfg.RequireNonce {
				nonce = c.Get(cfg.NonceHeader)
				if nonce == "" || len(nonce) > 256 {
					return fail()
				}
			}
			if cfg.RequireBodyDigest {
				sum := sha256.Sum256(c.Body())
				digest = hex.EncodeToString(sum[:])
				sent := c.Get(cfg.DigestHeader)
				if strings.HasPrefix(sent, "sha-256=") {
					sent = hex.EncodeToString(mustB64(strings.TrimPrefix(sent, "sha-256=")))
				}
				if !hmac.Equal([]byte(strings.ToLower(sent)), []byte(digest)) {
					return fail()
				}
			}
			canonical := c.Method() + " " + c.Path()
			if extended {
				canonical += " " + ts + " " + nonce + " " + digest
			}
			mac := hmac.New(sha256.New, []byte(cfg.Secret))
			mac.Write([]byte(canonical))
			expect := base64.StdEncoding.EncodeToString(mac.Sum(nil))
			if !hmac.Equal([]byte(c.Get(cfg.Header)), []byte(expect)) {
				return fail()
			}
			// Record nonce only after signature verifies.
			if cfg.RequireNonce && nonces.SeenOrRecord(nonce, 2*cfg.MaxSkew) {
				return cfg.Fail(c, vayu.Err(cfg.Status, "signature replay"))
			}
			return next(c)
		}
	}
}

func mustB64(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}

// SignRequest signs a method + path for HTTPSignature (legacy).
func SignRequest(secret, method, path string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(method + " " + path))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// SignRequestExtended signs the extended canonical string and returns
// signature plus the body digest header value.
func SignRequestExtended(secret, method, path string, ts int64, nonce string, body []byte) (sig, digest string) {
	sum := sha256.Sum256(body)
	digest = hex.EncodeToString(sum[:])
	canonical := method + " " + path + " " + strconv.FormatInt(ts, 10) + " " + nonce + " " + digest
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(canonical))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), digest
}
