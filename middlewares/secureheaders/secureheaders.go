package secureheaders

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	ContentTypeOptions string
	FrameOptions       string
	ReferrerPolicy     string
	HSTS               string
	CSP                string
}

type Option func(*Config)

func FrameOptions(v string) Option         { return func(c *Config) { c.FrameOptions = v } }
func ReferrerPolicy(v string) Option       { return func(c *Config) { c.ReferrerPolicy = v } }
func HSTS(v string) Option                 { return func(c *Config) { c.HSTS = v } }
func CSP(v string) Option                  { return func(c *Config) { c.CSP = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option            { return func(c *Config) { c.Enabled = &v } }
func ContentTypeOptions(v string) Option { return func(c *Config) { c.ContentTypeOptions = v } }

// SecureHeaders sets common security headers.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{
		ContentTypeOptions: "nosniff",
		FrameOptions:       "SAMEORIGIN",
		ReferrerPolicy:     "no-referrer",
		HSTS:               "max-age=31536000; includeSubDomains",
	}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			if cfg.ContentTypeOptions != "-" && cfg.ContentTypeOptions != "" {
				c.Set("X-Content-Type-Options", cfg.ContentTypeOptions)
			}
			if cfg.FrameOptions != "-" {
				c.Set("X-Frame-Options", cfg.FrameOptions)
			}
			if cfg.ReferrerPolicy != "-" {
				c.Set("Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.HSTS != "-" {
				c.Set("Strict-Transport-Security", cfg.HSTS)
			}
			if cfg.CSP != "" && cfg.CSP != "-" {
				c.Set("Content-Security-Policy", cfg.CSP)
			}
			return next(c)
		}
	}
}
