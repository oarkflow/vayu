package timeout

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type Config struct {
	base.Config
	Duration time.Duration
	Message  string
	Status   int
}

type Option func(*Config)

func Duration(v time.Duration) Option      { return func(c *Config) { c.Duration = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option   { return func(c *Config) { c.Status = v } }

type timeoutCtx struct {
	vayu.Ctx
	mu        sync.Mutex
	committed atomic.Bool
}

func (tc *timeoutCtx) commit() {
	tc.mu.Lock()
	tc.committed.Store(true)
	tc.mu.Unlock()
}

func (tc *timeoutCtx) Status(code int) vayu.Ctx {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if !tc.committed.Load() {
		tc.Ctx.Status(code)
	}
	return tc
}
func (tc *timeoutCtx) Set(k, v string) vayu.Ctx {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if !tc.committed.Load() {
		tc.Ctx.Set(k, v)
	}
	return tc
}
func (tc *timeoutCtx) Append(k, v string) vayu.Ctx {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if !tc.committed.Load() {
		tc.Ctx.Append(k, v)
	}
	return tc
}
func (tc *timeoutCtx) SendString(s string) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.SendString(s)
}
func (tc *timeoutCtx) SendBytes(b []byte) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.SendBytes(b)
}
func (tc *timeoutCtx) JSON(v any) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.JSON(v)
}
func (tc *timeoutCtx) JSONMap(m vayu.Map) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.JSONMap(m)
}

// Timeout bounds handler execution via context cancellation.
func New(d time.Duration, opts ...Option) vayu.Middleware {
	cfg := Config{Duration: d, Message: "handler timeout"}
	for _, o := range opts {
		o(&cfg)
	}
	d = cfg.Duration
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			ctx, cancel := context.WithTimeout(c.Context(), d)
			defer cancel()
			c.SetRequestContext(ctx)
			tc := &timeoutCtx{Ctx: c}
			type result struct {
				err      error
				panicVal any
			}
			done := make(chan result, 1)
			go func() {
				// Recover here: a panic in this goroutine cannot be
				// caught by Recover middleware in the caller goroutine.
				defer func() {
					if r := recover(); r != nil {
						done <- result{panicVal: r}
					}
				}()
				done <- result{err: next(tc)}
			}()
			select {
			case res := <-done:
				if res.panicVal != nil {
					panic(res.panicVal) // re-panic in caller goroutine
				}
				return res.err
			case <-ctx.Done():
				tc.commit()
				// The abandoned handler may still read request strings
				// that alias the connection's read buffer; never reuse it.
				c.Set("Connection", "close")
				status := cfg.Status
				if status == 0 {
					status = 504
				}
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
		}
	}
}
