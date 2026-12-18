package recover

import (
	"fmt"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	StackTrace bool
	LogFn      func(v any)
	Message    string
	Status     int
}

type Option func(*Config)

func StackTrace(v bool) Option             { return func(c *Config) { c.StackTrace = v } }
func LogFn(v func(v any)) Option           { return func(c *Config) { c.LogFn = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option   { return func(c *Config) { c.Status = v } }

// Recover recovers handler panics into 500 errors.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Message: "internal server error"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) (err error) {
			if cfg.Skipped(c) {
				return next(c)
			}
			defer func() {
				if r := recover(); r != nil {
					if cfg.LogFn != nil {
						cfg.LogFn(r)
					}
					msg := cfg.Message
					if cfg.StackTrace {
						msg = fmt.Sprintf("panic: %v", r)
					}
					status := cfg.Status
					if status == 0 {
						status = 500
					}
					err = cfg.Fail(c, vayu.Err(status, msg))
				}
			}()
			return next(c)
		}
	}
}
