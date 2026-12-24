package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type AuthConfig struct {
	base.Config
	Keys      []string
	Header    string
	Message   string
	Status    int
	Challenge string
	LocalsKey string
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
			for _, k := range cfg.Keys {
				if k == "" {
					continue
				}
				if subtle.ConstantTimeCompare([]byte(got), []byte(k)) == 1 {
					if cfg.LocalsKey != "" {
						c.Locals(cfg.LocalsKey, got)
					}
					return next(c)
				}
			}
			if challenge != "-" {
				c.Set("WWW-Authenticate", challenge)
			}
			return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message))
		}
	}
}

type APIKeyStore struct {
	mu   sync.RWMutex
	keys map[string]string
}

func NewAPIKeyStore() *APIKeyStore { return &APIKeyStore{keys: map[string]string{}} }

func hashKey(k string) string {
	h := sha256.Sum256([]byte(k))
	return fmt.Sprintf("%x", h)
}

func (s *APIKeyStore) Create(owner string) string {
	raw := make([]byte, 24)
	rand.Read(raw)
	key := "vayu_" + base64.RawURLEncoding.EncodeToString(raw)
	s.mu.Lock()
	s.keys[hashKey(key)] = owner
	s.mu.Unlock()
	return key
}

func (s *APIKeyStore) Verify(key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner, ok := s.keys[hashKey(key)]
	return owner, ok
}

func (s *APIKeyStore) Revoke(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, hashKey(key))
}

type Config struct {
	base.Config
	Header         string
	Message        string
	LocalsKey      string
	Status         int
	FallbackHeader string
	FallbackScheme string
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
			owner, ok := store.Verify(key)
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
			return next(c)
		}
	}
}
