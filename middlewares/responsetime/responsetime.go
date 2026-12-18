package responsetime

import (
	"fmt"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Header string
	Suffix string
}

type Option func(*Config)

func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option  { return func(c *Config) { c.Enabled = &v } }
func Suffix(v string) Option { return func(c *Config) { c.Suffix = v } }

// ResponseTime adds X-Response-Time header.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Header: "X-Response-Time", Suffix: "ms"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			start := time.Now()
			err := next(c)
			c.Set(cfg.Header, fmt.Sprintf("%d%s", time.Since(start).Milliseconds(), cfg.Suffix))
			return err
		}
	}
}
