package secured

import (
	"fmt"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	CSP                 string
	HSTSMaxAge          int
	HSTSValue           string
	FrameOptions        string
	ReferrerPolicy      string
	PermissionsPol      string
	CrossOriginOpener   string
	CrossOriginEmbedder string
	CrossOriginResource string
	ContentTypeOptions  string
	XSSProtection       string
}

type Option func(*Config)

func CSP(v string) Option                  { return func(c *Config) { c.CSP = v } }
func HSTSMaxAge(v int) Option              { return func(c *Config) { c.HSTSMaxAge = v } }
func HSTSValue(v string) Option            { return func(c *Config) { c.HSTSValue = v } }
func FrameOptions(v string) Option         { return func(c *Config) { c.FrameOptions = v } }
func ReferrerPolicy(v string) Option       { return func(c *Config) { c.ReferrerPolicy = v } }
func PermissionsPolicy(v string) Option    { return func(c *Config) { c.PermissionsPol = v } }
func CrossOriginOpener(v string) Option    { return func(c *Config) { c.CrossOriginOpener = v } }
func CrossOriginEmbedder(v string) Option  { return func(c *Config) { c.CrossOriginEmbedder = v } }
func CrossOriginResource(v string) Option  { return func(c *Config) { c.CrossOriginResource = v } }
func ContentTypeOptions(v string) Option   { return func(c *Config) { c.ContentTypeOptions = v } }
func XSSProtection(v string) Option        { return func(c *Config) { c.XSSProtection = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// Basic returns a lightweight security headers middleware (SAMEORIGIN, no-referrer, HSTS).
func Basic(opts ...Option) vayu.Middleware {
	cfg := Config{
		ContentTypeOptions: "nosniff",
		FrameOptions:       "SAMEORIGIN",
		ReferrerPolicy:     "no-referrer",
		HSTSValue:          "max-age=31536000; includeSubDomains",
		CSP:                "-",
		PermissionsPol:     "-",
		XSSProtection:      "-",
	}
	return New(cfg, opts...)
}

func New(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.HSTSMaxAge == 0 {
		cfg.HSTSMaxAge = 31536000
	}
	if cfg.FrameOptions == "" {
		cfg.FrameOptions = "DENY"
	}
	if cfg.ReferrerPolicy == "" {
		cfg.ReferrerPolicy = "strict-origin-when-cross-origin"
	}
	if cfg.CSP == "" {
		cfg.CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'self'"
	}
	if cfg.PermissionsPol == "" {
		cfg.PermissionsPol = "camera=(), microphone=(), geolocation=()"
	}
	if cfg.ContentTypeOptions == "" {
		cfg.ContentTypeOptions = "nosniff"
	}
	if cfg.XSSProtection == "" {
		cfg.XSSProtection = "0"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			if cfg.CSP != "-" {
				c.Set("Content-Security-Policy", cfg.CSP)
			}
			if cfg.HSTSValue == "-" {
			} else if cfg.HSTSValue != "" {
				c.Set("Strict-Transport-Security", cfg.HSTSValue)
			} else {
				c.Set("Strict-Transport-Security", fmt.Sprintf("max-age=%d; includeSubDomains; preload", cfg.HSTSMaxAge))
			}
			if cfg.FrameOptions != "-" {
				c.Set("X-Frame-Options", cfg.FrameOptions)
			}
			if cfg.ContentTypeOptions != "-" {
				c.Set("X-Content-Type-Options", cfg.ContentTypeOptions)
			}
			if cfg.ReferrerPolicy != "-" {
				c.Set("Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.PermissionsPol != "-" {
				c.Set("Permissions-Policy", cfg.PermissionsPol)
			}
			if cfg.XSSProtection != "-" {
				c.Set("X-XSS-Protection", cfg.XSSProtection)
			}
			if cfg.CrossOriginOpener != "" && cfg.CrossOriginOpener != "-" {
				c.Set("Cross-Origin-Opener-Policy", cfg.CrossOriginOpener)
			}
			if cfg.CrossOriginEmbedder != "" && cfg.CrossOriginEmbedder != "-" {
				c.Set("Cross-Origin-Embedder-Policy", cfg.CrossOriginEmbedder)
			}
			if cfg.CrossOriginResource != "" && cfg.CrossOriginResource != "-" {
				c.Set("Cross-Origin-Resource-Policy", cfg.CrossOriginResource)
			}
			return next(c)
		}
	}
}
