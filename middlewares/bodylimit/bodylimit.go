package bodylimit

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Max     int64
	Message string
	Status  int
}

type Option func(*Config)

func Max(v int64) Option                  { return func(c *Config) { c.Max = v } }
func Message(v string) Option             { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option   { return func(c *Config) { c.Status = v } }

// BodyLimit rejects bodies over limit.
func New(max int64, opts ...Option) vayu.Middleware {
	cfg := Config{Max: max, Message: "request body too large"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if !cfg.Skipped(c) && int64(len(c.Body())) > cfg.Max {
				status := cfg.Status
				if status == 0 {
					status = 413
				}
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}
