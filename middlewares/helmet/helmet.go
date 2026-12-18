package helmet

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	CSP                 string
	FrameOptions        string
	HSTS                string
	ContentTypeOptions  string
	ReferrerPolicy      string
	XSSProtection       string
	CrossOriginOpener   string
	CrossOriginResource string
	CrossOriginEmbedder string
	PermissionsPolicy   string
}

type Option func(*Config)

func CSP(v string) Option                  { return func(c *Config) { c.CSP = v } }
func FrameOptions(v string) Option         { return func(c *Config) { c.FrameOptions = v } }
func HSTS(v string) Option                 { return func(c *Config) { c.HSTS = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option              { return func(c *Config) { c.Enabled = &v } }
func ContentTypeOptions(v string) Option { return func(c *Config) { c.ContentTypeOptions = v } }
func ReferrerPolicy(v string) Option     { return func(c *Config) { c.ReferrerPolicy = v } }
func XSSProtection(v string) Option      { return func(c *Config) { c.XSSProtection = v } }
func CrossOriginOpener(v string) Option  { return func(c *Config) { c.CrossOriginOpener = v } }
func CrossOriginResource(v string) Option {
	return func(c *Config) { c.CrossOriginResource = v }
}
func CrossOriginEmbedder(v string) Option {
	return func(c *Config) { c.CrossOriginEmbedder = v }
}
func PermissionsPolicy(v string) Option { return func(c *Config) { c.PermissionsPolicy = v } }

// Helmet security headers preset.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{
		CSP: "default-src 'self'", FrameOptions: "DENY",
		HSTS: "max-age=31536000; includeSubDomains", ContentTypeOptions: "nosniff",
		ReferrerPolicy: "no-referrer", XSSProtection: "0",
		CrossOriginOpener: "same-origin", CrossOriginResource: "same-origin",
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
			if cfg.ReferrerPolicy != "-" && cfg.ReferrerPolicy != "" {
				c.Set("Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.XSSProtection != "-" && cfg.XSSProtection != "" {
				c.Set("X-XSS-Protection", cfg.XSSProtection)
			}
			if cfg.HSTS != "-" {
				c.Set("Strict-Transport-Security", cfg.HSTS)
			}
			if cfg.CSP != "-" && cfg.CSP != "" {
				c.Set("Content-Security-Policy", cfg.CSP)
			}
			if cfg.CrossOriginOpener != "-" && cfg.CrossOriginOpener != "" {
				c.Set("Cross-Origin-Opener-Policy", cfg.CrossOriginOpener)
			}
			if cfg.CrossOriginResource != "-" && cfg.CrossOriginResource != "" {
				c.Set("Cross-Origin-Resource-Policy", cfg.CrossOriginResource)
			}
			if cfg.CrossOriginEmbedder != "-" && cfg.CrossOriginEmbedder != "" {
				c.Set("Cross-Origin-Embedder-Policy", cfg.CrossOriginEmbedder)
			}
			if cfg.PermissionsPolicy != "-" && cfg.PermissionsPolicy != "" {
				c.Set("Permissions-Policy", cfg.PermissionsPolicy)
			}
			return next(c)
		}
	}
}
