package methodoverride

import (
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Header        string
	FormField     string
	SourceMethods []string
}

type Option func(*Config)

func Header(v string) Option            { return func(c *Config) { c.Header = v } }
func FormField(v string) Option         { return func(c *Config) { c.FormField = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option          { return func(c *Config) { c.Enabled = &v } }
func SourceMethods(v []string) Option { return func(c *Config) { c.SourceMethods = v } }

// MethodOverride allows _method form field / X-HTTP-Method-Override.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Header: "X-HTTP-Method-Override", FormField: "_method", SourceMethods: []string{"POST"}}
	for _, o := range opts {
		o(&cfg)
	}
	sourceMethods := cfg.SourceMethods
	if len(sourceMethods) == 0 {
		sourceMethods = []string{"POST"}
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			cc := c
			allowed := false
			for _, m := range sourceMethods {
				if cc.Method() == m {
					allowed = true
				}
			}
			if allowed {
				m := ""
				if cfg.Header != "-" && cfg.Header != "" {
					m = c.Get(cfg.Header)
				}
				if m == "" && cfg.FormField != "-" && cfg.FormField != "" {
					m = cc.FormValue(cfg.FormField)
				}
				if m != "" {
					cc.SetMethod(strings.ToUpper(m))
				}
			}
			return next(c)
		}
	}
}
