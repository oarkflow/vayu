package maintenance

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	RetryAfter       string
	AllowPaths       []string
	Message          string
	Status           int
	RetryAfterHeader string
}

type Option func(*Config)

func RetryAfter(v string) Option           { return func(c *Config) { c.RetryAfter = v } }
func AllowPaths(v []string) Option         { return func(c *Config) { c.AllowPaths = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Status(v int) Option                  { return func(c *Config) { c.Status = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option            { return func(c *Config) { c.Enabled = &v } }
func RetryAfterHeader(v string) Option { return func(c *Config) { c.RetryAfterHeader = v } }

func New(retryAfter string, allowPaths ...string) vayu.Middleware {
	return NewWithConfig(Config{RetryAfter: retryAfter, AllowPaths: allowPaths})
}

func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	retryAfter, allowPaths := cfg.RetryAfter, cfg.AllowPaths
	msg, status := cfg.Message, cfg.Status
	if msg == "" {
		msg = "maintenance"
	}
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			for _, p := range allowPaths {
				if c.Path() == p {
					return next(c)
				}
			}
			if cfg.RetryAfterHeader != "-" {
				hdr := cfg.RetryAfterHeader
				if hdr == "" {
					hdr = "Retry-After"
				}
				c.Set(hdr, retryAfter)
			}
			return cfg.Fail(c, vayu.Err(status, msg))
		}
	}
}
