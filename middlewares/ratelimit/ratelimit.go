package ratelimit

import (
	"strings"
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Limit            int
	Window           time.Duration
	KeyFn            func(c vayu.Ctx) string
	Message          string
	Status           int
	RetryAfterHeader string
}

type Option func(*Config)

func Limit(v int) Option                   { return func(c *Config) { c.Limit = v } }
func Window(v time.Duration) Option        { return func(c *Config) { c.Window = v } }
func KeyFn(v func(c vayu.Ctx) string) Option { return func(c *Config) { c.KeyFn = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option           { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option             { return func(c *Config) { c.Status = v } }
func RetryAfterHeader(v string) Option { return func(c *Config) { c.RetryAfterHeader = v } }

// RateLimit is a per-IP token-bucket limiter (limit per window).
func New(limit int, window time.Duration, opts ...Option) vayu.Middleware {
	cfg := Config{Limit: limit, Window: window, Message: "rate limit exceeded"}
	for _, o := range opts {
		o(&cfg)
	}
	limit, window = cfg.Limit, cfg.Window
	type bucket struct {
		tokens float64
		last   time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}
	rate := float64(limit) / window.Seconds()
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			cc := c
			key := cc.RemoteIP()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			if key == "" {
				key = "unknown"
			}
			now := time.Now()
			mu.Lock()
			b := buckets[key]
			if b == nil {
				b = &bucket{tokens: float64(limit), last: now}
				buckets[strings.Clone(key)] = b
			}
			b.tokens += now.Sub(b.last).Seconds() * rate
			if b.tokens > float64(limit) {
				b.tokens = float64(limit)
			}
			b.last = now
			allowed := b.tokens >= 1
			if allowed {
				b.tokens--
			}
			mu.Unlock()
			if !allowed {
				if cfg.RetryAfterHeader != "-" {
					hdr := cfg.RetryAfterHeader
					if hdr == "" {
						hdr = "Retry-After"
					}
					c.Set(hdr, fmt.Sprint(int(window.Seconds())))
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

func PerIPLimit(v int) PerIPOption                    { return func(c *PerIPConfig) { c.Limit = v } }
func PerIPWindow(v time.Duration) PerIPOption         { return func(c *PerIPConfig) { c.Window = v } }
func PerIPMessage(v string) PerIPOption               { return func(c *PerIPConfig) { c.Message = v } }
func PerIPSkip(fn func(c vayu.Ctx) bool) PerIPOption  { return func(c *PerIPConfig) { c.Skip = fn } }
func PerIPErrorHandler(fn func(c vayu.Ctx, err error) error) PerIPOption {
	return func(c *PerIPConfig) { c.ErrorHandler = fn }
}
func PerIPEnabled(v bool) PerIPOption            { return func(c *PerIPConfig) { c.Enabled = &v } }
func PerIPStatus(v int) PerIPOption              { return func(c *PerIPConfig) { c.Status = v } }
func PerIPRetryAfter(v string) PerIPOption       { return func(c *PerIPConfig) { c.RetryAfter = v } }
func PerIPRetryAfterHeader(v string) PerIPOption { return func(c *PerIPConfig) { c.RetryAfterHeader = v } }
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
			b := buckets[key]
			if b == nil || time.Now().After(b.reset) {
				b = &bucket{reset: time.Now().Add(window)}
				buckets[strings.Clone(key)] = b
			}
			b.count++
			over := b.count > limit
			mu.Unlock()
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
