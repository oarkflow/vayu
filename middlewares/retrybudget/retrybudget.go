package retrybudget

import (
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

type Config struct {
	RetryHeader  string
	Ratio        float64
	MinPerSecond int64
	MaxTokens    int64
	Skip         func(c vayu.Ctx) bool
	Enabled      *bool
}

type Option func(*Config)

func Header(h string) Option  { return func(c *Config) { c.RetryHeader = h } }
func Ratio(r float64) Option  { return func(c *Config) { c.Ratio = r } }
func Enabled(v bool) Option   { return func(c *Config) { c.Enabled = &v } }

// RetryBudget limits incoming retry storms using a request-funded token bucket.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{
		RetryHeader:  "X-Retry-Attempt",
		Ratio:        0.2,
		MinPerSecond: 10,
		MaxTokens:    1000,
	}
	for _, o := range opts {
		o(&cfg)
	}
	var mu sync.Mutex
	tokens := float64(cfg.MinPerSecond)
	lastRefill := time.Now()

	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			isRetry := c.Get(cfg.RetryHeader) != ""
			mu.Lock()
			now := time.Now()
			if elapsed := now.Sub(lastRefill).Seconds(); elapsed > 0 {
				tokens += elapsed * float64(cfg.MinPerSecond)
				lastRefill = now
			}
			if !isRetry {
				tokens += cfg.Ratio
				if tokens > float64(cfg.MaxTokens) {
					tokens = float64(cfg.MaxTokens)
				}
				mu.Unlock()
				return next(c)
			}
			if tokens < 1.0 {
				mu.Unlock()
				c.Set("Retry-After", "1")
				return vayu.Err(429, "retry budget exhausted")
			}
			tokens -= 1.0
			mu.Unlock()
			return next(c)
		}
	}
}
