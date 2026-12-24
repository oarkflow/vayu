package ratelimit

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type Config struct {
	base.Config
	Limit            int
	Window           time.Duration
	KeyFn            func(c vayu.Ctx) string
	Message          string
	Status           int
	RetryAfterHeader string
	Store            Store // pluggable; default in-memory with eviction
	Headers          *bool // X-RateLimit-* headers, default true
}

// Store is the pluggable rate-limit backend (shared across replicas
// when backed by e.g. Redis). Take consumes one token for key.
type Store interface {
	Take(key string, limit int, window time.Duration) (allowed bool, remaining int, reset time.Duration)
}

// MemoryStore is the default token-bucket store. Expired/idle
// buckets are evicted so the map cannot grow without bound.
type MemoryStore struct {
	mu      sync.Mutex
	buckets map[string]*memBucket
	calls   int
}
type memBucket struct {
	tokens float64
	last   time.Time
	window time.Duration
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{buckets: map[string]*memBucket{}} }

// Len reports live buckets (tests/metrics).
func (m *MemoryStore) Len() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.buckets) }

func (m *MemoryStore) Take(key string, limit int, window time.Duration) (bool, int, time.Duration) {
	now := time.Now()
	rate := float64(limit) / window.Seconds()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.calls%64 == 0 || len(m.buckets) > 1024 {
		for k, b := range m.buckets {
			// Full bucket idle for a window == fresh bucket; drop it.
			if now.Sub(b.last) > b.window {
				delete(m.buckets, k)
			}
		}
	}
	b := m.buckets[key]
	if b == nil {
		b = &memBucket{tokens: float64(limit), last: now, window: window}
		m.buckets[strings.Clone(key)] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > float64(limit) {
		b.tokens = float64(limit)
	}
	b.last = now
	b.window = window
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	remaining := int(b.tokens)
	reset := time.Duration(0)
	if rate > 0 {
		reset = time.Duration((float64(limit)-b.tokens)/rate) * time.Second
	}
	return allowed, remaining, reset
}

type Option func(*Config)

func Limit(v int) Option                     { return func(c *Config) { c.Limit = v } }
func Window(v time.Duration) Option          { return func(c *Config) { c.Window = v } }
func KeyFn(v func(c vayu.Ctx) string) Option { return func(c *Config) { c.KeyFn = v } }
func Message(v string) Option                { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option   { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option            { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option              { return func(c *Config) { c.Status = v } }
func RetryAfterHeader(v string) Option { return func(c *Config) { c.RetryAfterHeader = v } }
func WithStore(v Store) Option         { return func(c *Config) { c.Store = v } }
func Headers(v bool) Option            { return func(c *Config) { c.Headers = &v } }

// RateLimit is a per-IP token-bucket limiter (limit per window).
func New(limit int, window time.Duration, opts ...Option) vayu.Middleware {
	cfg := Config{Limit: limit, Window: window, Message: "rate limit exceeded"}
	for _, o := range opts {
		o(&cfg)
	}
	limit, window = cfg.Limit, cfg.Window
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			key := c.RemoteIP()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			if key == "" {
				key = "unknown"
			}
			allowed, remaining, reset := store.Take(key, limit, window)
			if cfg.Headers == nil || *cfg.Headers {
				c.Set("X-RateLimit-Limit", fmt.Sprint(limit))
				c.Set("X-RateLimit-Remaining", fmt.Sprint(remaining))
				c.Set("X-RateLimit-Reset", fmt.Sprint(int(reset.Seconds())))
			}
			if !allowed {
				if cfg.RetryAfterHeader != "-" {
					hdr := cfg.RetryAfterHeader
					if hdr == "" {
						hdr = "Retry-After"
					}
					retry := int(reset.Seconds())
					if retry < 1 {
						retry = 1
					}
					c.Set(hdr, fmt.Sprint(retry))
				}
				status := cfg.Status
				if status == 0 {
					status = 429
				}
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}

type PerIPConfig struct {
	base.Config
	Limit            int
	Window           time.Duration
	Message          string
	Status           int
	RetryAfter       string
	RetryAfterHeader string
	KeyFn            func(c vayu.Ctx) string
}

type PerIPOption func(*PerIPConfig)

func PerIPLimit(v int) PerIPOption                   { return func(c *PerIPConfig) { c.Limit = v } }
func PerIPWindow(v time.Duration) PerIPOption        { return func(c *PerIPConfig) { c.Window = v } }
func PerIPMessage(v string) PerIPOption              { return func(c *PerIPConfig) { c.Message = v } }
func PerIPSkip(fn func(c vayu.Ctx) bool) PerIPOption { return func(c *PerIPConfig) { c.Skip = fn } }
func PerIPErrorHandler(fn func(c vayu.Ctx, err error) error) PerIPOption {
	return func(c *PerIPConfig) { c.ErrorHandler = fn }
}
func PerIPEnabled(v bool) PerIPOption      { return func(c *PerIPConfig) { c.Enabled = &v } }
func PerIPStatus(v int) PerIPOption        { return func(c *PerIPConfig) { c.Status = v } }
func PerIPRetryAfter(v string) PerIPOption { return func(c *PerIPConfig) { c.RetryAfter = v } }
func PerIPRetryAfterHeader(v string) PerIPOption {
	return func(c *PerIPConfig) { c.RetryAfterHeader = v }
}
func PerIPKeyFn(v func(c vayu.Ctx) string) PerIPOption {
	return func(c *PerIPConfig) { c.KeyFn = v }
}

// PerIPRateLimit limits requests per IP per window.
func PerIP(limit int, window time.Duration, opts ...PerIPOption) vayu.Middleware {
	cfg := PerIPConfig{Limit: limit, Window: window, Message: "rate limit exceeded"}
	for _, o := range opts {
		o(&cfg)
	}
	limit, window = cfg.Limit, cfg.Window
	type bucket struct {
		count int
		reset time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}
	status := cfg.Status
	if status == 0 {
		status = 429
	}
	retryAfter := cfg.RetryAfter
	if retryAfter == "" {
		retryAfter = "1"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			key := c.RemoteIP()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			mu.Lock()
			if len(buckets) > 4096 {
				now := time.Now()
				for k, ob := range buckets {
					if now.After(ob.reset) {
						delete(buckets, k)
					}
				}
			}
			b := buckets[key]
			if b == nil || time.Now().After(b.reset) {
				b = &bucket{reset: time.Now().Add(window)}
				buckets[strings.Clone(key)] = b
			}
			b.count++
			over := b.count > limit
			remaining := limit - b.count
			if remaining < 0 {
				remaining = 0
			}
			reset := int(time.Until(b.reset).Seconds())
			mu.Unlock()
			c.Set("X-RateLimit-Limit", fmt.Sprint(limit))
			c.Set("X-RateLimit-Remaining", fmt.Sprint(remaining))
			c.Set("X-RateLimit-Reset", fmt.Sprint(reset))
			if over {
				if cfg.RetryAfterHeader != "-" {
					hdr := cfg.RetryAfterHeader
					if hdr == "" {
						hdr = "Retry-After"
					}
					c.Set(hdr, retryAfter)
				}
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}
