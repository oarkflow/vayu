package adaptiveconcurrency

import (
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Initial       int
	Message       string
	Status        int
	FastThreshold time.Duration
	SlowThreshold time.Duration
}

type Option func(*Config)

func Initial(v int) Option                 { return func(c *Config) { c.Initial = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option             { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option               { return func(c *Config) { c.Status = v } }
func FastThreshold(v time.Duration) Option { return func(c *Config) { c.FastThreshold = v } }
func SlowThreshold(v time.Duration) Option { return func(c *Config) { c.SlowThreshold = v } }

// AdaptiveConcurrency applies gradient-style auto-tuned concurrency limiting.
func New(initial int, opts ...Option) vayu.Middleware {
	cfg := Config{Initial: initial, Message: "adaptive limit", Status: 503, FastThreshold: 50 * time.Millisecond, SlowThreshold: 500 * time.Millisecond}
	for _, o := range opts {
		o(&cfg)
	}
	initial = cfg.Initial
	var limit atomic.Int64
	var inflight atomic.Int64
	limit.Store(int64(initial))
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	fast, slow := cfg.FastThreshold, cfg.SlowThreshold
	if fast == 0 {
		fast = 50 * time.Millisecond
	}
	if slow == 0 {
		slow = 500 * time.Millisecond
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			cur := inflight.Add(1)
			defer inflight.Add(-1)
			if cur > limit.Load() {
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
			start := time.Now()
			err := next(c)
			dur := time.Since(start)
			if dur < fast {
				limit.Add(1)
			} else if dur > slow && limit.Load() > 1 {
				limit.Add(-1)
			}
			return err
		}
	}
}
