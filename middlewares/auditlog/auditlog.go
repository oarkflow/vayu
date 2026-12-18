package auditlog

import (
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Fn func(c vayu.Ctx, status int, dur time.Duration)
}

type Option func(*Config)

func Fn(v func(c vayu.Ctx, status int, dur time.Duration)) Option {
	return func(c *Config) { c.Fn = v }
}
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

func New(fn func(c vayu.Ctx, status int, dur time.Duration), opts ...Option) vayu.Middleware {
	cfg := Config{Fn: fn}
	for _, o := range opts {
		o(&cfg)
	}
	fn = cfg.Fn
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) || fn == nil {
				return next(c)
			}
			start := time.Now()
			err := next(c)
			fn(c, c.StatusCode(), time.Since(start))
			return err
		}
	}
}
