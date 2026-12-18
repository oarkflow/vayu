package realip

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Trusted   []string
	LocalsKey string
}

type Option func(*Config)

func Trusted(v []string) Option           { return func(c *Config) { c.Trusted = v } }
func LocalsKey(v string) Option           { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// RealIP resolves client IP from trusted proxy headers into Locals.
func New(trusted ...string) vayu.Middleware {
	return NewWithConfig(Config{Trusted: trusted})
}

func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "real_ip"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			c.Locals(cfg.LocalsKey, c.IP(cfg.Trusted...))
			return next(c)
		}
	}
}
