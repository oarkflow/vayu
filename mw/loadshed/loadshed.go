package loadshed

import (
	"runtime"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
)

type Config struct {
	MaxInFlight   int64
	MaxGoroutines int
	MaxHeapBytes  uint64
	RetryAfter    string
	Skip          func(c vayu.Ctx) bool
	ErrorHandler  func(c vayu.Ctx, err error) error
	Enabled       *bool
}

type Option func(*Config)

func MaxInFlight(n int64) Option   { return func(c *Config) { c.MaxInFlight = n } }
func MaxGoroutines(n int) Option   { return func(c *Config) { c.MaxGoroutines = n } }
func MaxHeapBytes(b uint64) Option { return func(c *Config) { c.MaxHeapBytes = b } }
func Skip(fn func(c vayu.Ctx) bool) Option {
	return func(c *Config) { c.Skip = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// LoadShed rejects requests with 503 when inflight, goroutine, or heap thresholds are exceeded.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{RetryAfter: "1"}
	for _, o := range opts {
		o(&cfg)
	}
	var inflight atomic.Int64
	var lastMemCheck atomic.Int64
	var cachedHeap atomic.Uint64

	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			cur := inflight.Add(1)
			defer inflight.Add(-1)

			shed := false
			if cfg.MaxInFlight > 0 && cur > cfg.MaxInFlight {
				shed = true
			} else if cfg.MaxGoroutines > 0 && runtime.NumGoroutine() > cfg.MaxGoroutines {
				shed = true
			} else if cfg.MaxHeapBytes > 0 {
				now := time.Now().UnixNano()
				prev := lastMemCheck.Load()
				if now-prev > int64(200*time.Millisecond) && lastMemCheck.CompareAndSwap(prev, now) {
					var ms runtime.MemStats
					runtime.ReadMemStats(&ms)
					cachedHeap.Store(ms.HeapAlloc)
				}
				if cachedHeap.Load() > cfg.MaxHeapBytes {
					shed = true
				}
			}
			if shed {
				if cfg.RetryAfter != "" {
					c.Set("Retry-After", cfg.RetryAfter)
				}
				err := vayu.Err(503, "server overloaded: load shed")
				if cfg.ErrorHandler != nil {
					return cfg.ErrorHandler(c, err)
				}
				return err
			}
			return next(c)
		}
	}
}
