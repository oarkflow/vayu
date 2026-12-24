package circuitbreaker

import (
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type Config struct {
	base.Config
	Threshold int
	Reset     time.Duration
	Message   string
	Status    int
}

type Option func(*Config)

func Threshold(v int) Option               { return func(c *Config) { c.Threshold = v } }
func Reset(v time.Duration) Option         { return func(c *Config) { c.Reset = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Status(v int) Option                  { return func(c *Config) { c.Status = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// CircuitBreaker opens after failure threshold, half-open after reset.
type CircuitBreaker struct {
	Threshold int
	Reset     time.Duration
	Message   string
	Status    int
	mu        sync.Mutex
	failures  int
	openUntil time.Time
}

func (cb *CircuitBreaker) Middleware(opts ...Option) vayu.Middleware {
	cfg := Config{Threshold: cb.Threshold, Reset: cb.Reset, Message: cb.Message, Status: cb.Status}
	for _, o := range opts {
		o(&cfg)
	}
	return cb.MiddlewareWithConfig(cfg)
}

func (cb *CircuitBreaker) MiddlewareWithConfig(cfg Config) vayu.Middleware {
	threshold := cfg.Threshold
	if threshold == 0 {
		threshold = cb.Threshold
	}
	if threshold == 0 {
		threshold = 5
	}
	reset := cfg.Reset
	if reset == 0 {
		reset = cb.Reset
	}
	if reset == 0 {
		reset = 30 * time.Second
	}
	msg := cfg.Message
	if msg == "" {
		msg = "circuit open"
	}
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			cb.mu.Lock()
			if time.Now().Before(cb.openUntil) {
				cb.mu.Unlock()
				return cfg.Fail(c, vayu.Err(status, msg))
			}
			cb.mu.Unlock()
			err := next(c)
			cb.mu.Lock()
			if err != nil || c.StatusCode() >= 500 {
				cb.failures++
				if cb.failures >= threshold {
					cb.openUntil = time.Now().Add(reset)
					cb.failures = 0
				}
			} else {
				cb.failures = 0
			}
			cb.mu.Unlock()
			return err
		}
	}
}
