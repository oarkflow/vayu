package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type AuthConfig struct {
	base.Config
	Keys []string
	// StaticKeys carry owner/scopes/expiry per key (preferred over Keys).
	StaticKeys     []StaticKey
	RequiredScopes []string
	Header         string
	Message        string
	Status         int
	Challenge      string
	LocalsKey      string
}

type AuthOption func(*AuthConfig)

func Keys(v []string) AuthOption                   { return func(c *AuthConfig) { c.Keys = v } }
func AuthHeader(v string) AuthOption               { return func(c *AuthConfig) { c.Header = v } }
func AuthMessage(v string) AuthOption              { return func(c *AuthConfig) { c.Message = v } }
func AuthStatus(v int) AuthOption                  { return func(c *AuthConfig) { c.Status = v } }
func AuthChallenge(v string) AuthOption            { return func(c *AuthConfig) { c.Challenge = v } }
func AuthLocalsKey(v string) AuthOption            { return func(c *AuthConfig) { c.LocalsKey = v } }
func AuthSkip(fn func(c vayu.Ctx) bool) AuthOption { return func(c *AuthConfig) { c.Skip = fn } }
func AuthErrorHandler(fn func(c vayu.Ctx, err error) error) AuthOption {
	return func(c *AuthConfig) { c.ErrorHandler = fn }
}
func AuthEnabled(v bool) AuthOption { return func(c *AuthConfig) { c.Enabled = &v } }
func AuthStaticKeys(v []StaticKey) AuthOption {
	return func(c *AuthConfig) { c.StaticKeys = v }
}
func AuthRequiredScopes(v ...string) AuthOption {
	return func(c *AuthConfig) { c.RequiredScopes = v }
}

// StaticKey is a configured API key with expiry and scopes.
type StaticKey struct {
	Key       string
	Owner     string
	Scopes    []string
	ExpiresAt time.Time // zero = no expiry
}

func hasScopes(have, need []string) bool {
	for _, n := range need {
		found := false
		for _, h := range have {
			if h == n || h == "*" {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// constantTimeKeyEqual compares via hashes: no length/content timing leak.
func constantTimeKeyEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1 && a != "" && b != ""
}

func AuthAPIKey(keys ...string) vayu.Middleware {
	return AuthAPIKeyWithConfig(AuthConfig{Keys: keys})
}

func AuthAPIKeyWithConfig(cfg AuthConfig, opts ...AuthOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "X-Api-Key"
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	challenge := cfg.Challenge
	if challenge == "" {
		challenge = "Bearer"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			got := c.Get(cfg.Header)
			matched := false
			var matchedKey *StaticKey
			for _, k := range cfg.Keys { // no early exit: timing
				if constantTimeKeyEqual(got, k) {
					matched = true
				}
			}
			now := time.Now()
			for i := range cfg.StaticKeys {
				sk := &cfg.StaticKeys[i]
				if constantTimeKeyEqual(got, sk.Key) &&
					(sk.ExpiresAt.IsZero() || now.Before(sk.ExpiresAt)) &&
					hasScopes(sk.Scopes, cfg.RequiredScopes) {
					matched = true
					matchedKey = sk
				}
			}
			if matched && (len(cfg.RequiredScopes) == 0 || matchedKey != nil) {
				if cfg.LocalsKey != "" {
					c.Locals(cfg.LocalsKey, got)
				}
				if matchedKey != nil {
					c.Locals("api_owner", matchedKey.Owner)
					c.Locals("api_scopes", matchedKey.Scopes)
					c.SetPrincipal(vayu.Principal{ID: matchedKey.Owner, Authenticated: true,
						Claims: map[string]any{"api_scopes": matchedKey.Scopes}})
				}
				return next(c)
			}
			if challenge != "-" {
				c.Set("WWW-Authenticate", challenge)
			}
			return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message))
		}
	}
}

// KeyRecord is stored key metadata (never the key itself; keys are
// stored only as SHA-256 hashes).
type KeyRecord struct {
	ID        string
	Owner     string
	Scopes    []string
	CreatedAt time.Time
	ExpiresAt time.Time // zero = no expiry
	RotatedTo string    // ID of replacement key, if rotated
}

type APIKeyStore struct {
	mu   sync.RWMutex
	keys map[string]*KeyRecord // sha256(key) hex -> record
}

func NewAPIKeyStore() *APIKeyStore { return &APIKeyStore{keys: map[string]*KeyRecord{}} }

func hashKey(k string) string {
	h := sha256.Sum256([]byte(k))
	return hex.EncodeToString(h[:])
}

type CreateOptions struct {
	Scopes    []string
	ExpiresAt time.Time
	TTL       time.Duration // alternative to ExpiresAt
}

func (s *APIKeyStore) Create(owner string) string {
	key, _ := s.CreateWithOptions(owner, CreateOptions{})
	return key
}

func (s *APIKeyStore) CreateWithOptions(owner string, opts CreateOptions) (string, KeyRecord) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("apikey: crypto/rand unavailable: " + err.Error())
	}
	key := "vayu_" + base64.RawURLEncoding.EncodeToString(raw)
	idRaw := make([]byte, 8)
	_, _ = rand.Read(idRaw)
	rec := &KeyRecord{
		ID: hex.EncodeToString(idRaw), Owner: owner,
		Scopes: append([]string{}, opts.Scopes...), CreatedAt: time.Now(),
		ExpiresAt: opts.ExpiresAt,
	}
	if rec.ExpiresAt.IsZero() && opts.TTL > 0 {
		rec.ExpiresAt = rec.CreatedAt.Add(opts.TTL)
	}
	s.mu.Lock()
	s.keys[hashKey(key)] = rec
	s.mu.Unlock()
	return key, *rec
}

// Rotate mints a replacement for oldKey with the same owner/scopes and
// expires the old key after grace (0 = immediately). Returns "" if
// oldKey is unknown/expired.
func (s *APIKeyStore) Rotate(oldKey string, grace time.Duration) (string, bool) {
	s.mu.Lock()
	old, ok := s.keys[hashKey(oldKey)]
	if !ok || old == nil || (!old.ExpiresAt.IsZero() && !time.Now().Before(old.ExpiresAt)) {
		s.mu.Unlock()
		return "", false
	}
	owner, scopes := old.Owner, append([]string{}, old.Scopes...)
	s.mu.Unlock()
	key, rec := s.CreateWithOptions(owner, CreateOptions{Scopes: scopes})
	s.mu.Lock()
	if cur, ok := s.keys[hashKey(oldKey)]; ok {
		cur.RotatedTo = rec.ID
		cur.ExpiresAt = time.Now().Add(grace)
	}
	s.mu.Unlock()
	return key, true
}

func (s *APIKeyStore) lookup(key string) (KeyRecord, bool) {
	if s == nil || key == "" {
		return KeyRecord{}, false
	}
	s.mu.RLock()
	rec, ok := s.keys[hashKey(key)]
	s.mu.RUnlock()
	if !ok || rec == nil {
		return KeyRecord{}, false
	}
	if !rec.ExpiresAt.IsZero() && !time.Now().Before(rec.ExpiresAt) {
		return KeyRecord{}, false
	}
	out := *rec
	out.Scopes = append([]string{}, rec.Scopes...)
	return out, true
}

func (s *APIKeyStore) Verify(key string) (string, bool) {
	rec, ok := s.lookup(key)
	return rec.Owner, ok
}

// VerifyRecord returns full metadata for a valid, unexpired key.
func (s *APIKeyStore) VerifyRecord(key string) (KeyRecord, bool) { return s.lookup(key) }

// VerifyScoped additionally requires all scopes.
func (s *APIKeyStore) VerifyScoped(key string, scopes ...string) (KeyRecord, bool) {
	rec, ok := s.lookup(key)
	if !ok || !hasScopes(rec.Scopes, scopes) {
		return KeyRecord{}, false
	}
	return rec, true
}

func (s *APIKeyStore) Revoke(key string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.keys, hashKey(key))
	s.mu.Unlock()
}

type Config struct {
	base.Config
	Header         string
	Message        string
	LocalsKey      string
	Status         int
	FallbackHeader string
	FallbackScheme string
	RequiredScopes []string
}

type Option func(*Config)

func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option          { return func(c *Config) { c.Enabled = &v } }
func LocalsKey(v string) Option      { return func(c *Config) { c.LocalsKey = v } }
func Status(v int) Option            { return func(c *Config) { c.Status = v } }
func FallbackHeader(v string) Option { return func(c *Config) { c.FallbackHeader = v } }
func FallbackScheme(v string) Option { return func(c *Config) { c.FallbackScheme = v } }
func RequiredScopes(v ...string) Option {
	return func(c *Config) { c.RequiredScopes = v }
}

func New(store *APIKeyStore, opts ...Option) vayu.Middleware {
	cfg := Config{Header: "X-API-Key", Message: "invalid API key", LocalsKey: "api_owner", Status: 401, FallbackHeader: "Authorization", FallbackScheme: "Bearer"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			key := c.Get(cfg.Header)
			if key == "" && cfg.FallbackHeader != "-" && cfg.FallbackHeader != "" {
				key = c.Get(cfg.FallbackHeader)
				if cfg.FallbackScheme != "" && cfg.FallbackScheme != "-" {
					key = strings.TrimPrefix(key, cfg.FallbackScheme+" ")
				}
			}
			rec, ok := store.VerifyScoped(key, cfg.RequiredScopes...)
			owner := rec.Owner
			if !ok {
				status := cfg.Status
				if status == 0 {
					status = 401
				}
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
			localsKey := cfg.LocalsKey
			if localsKey == "" {
				localsKey = "api_owner"
			}
			c.Locals(localsKey, owner)
			c.Locals("api_key_id", rec.ID)
			c.Locals("api_scopes", rec.Scopes)
			c.SetPrincipal(vayu.Principal{ID: owner, Authenticated: true,
				Claims: map[string]any{"api_key_id": rec.ID, "api_scopes": rec.Scopes}})
			return next(c)
		}
	}
}
