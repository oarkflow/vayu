package concurrencylimit

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Limit   int
	Message string
	Status  int
}

type Option func(*Config)

func Limit(v int) Option                   { return func(c *Config) { c.Limit = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option   { return func(c *Config) { c.Status = v } }

// ConcurrencyLimit bounds concurrent handler executions.
func New(n int, opts ...Option) vayu.Middleware {
	cfg := Config{Limit: n, Message: "server busy"}
	for _, o := range opts {
		o(&cfg)
	}
	sem := make(chan struct{}, cfg.Limit)
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				return next(c)
			default:
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
		}
	}
}
