package redirect

import (
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type HTTPSConfig struct {
	base.Config
	Status      int
	ProtoHeader string
	ProtoValue  string
	Scheme      string
}

type HTTPSOption func(*HTTPSConfig)

func HTTPSStatus(v int) HTTPSOption              { return func(c *HTTPSConfig) { c.Status = v } }
func HTTPSSkip(fn func(c vayu.Ctx) bool) HTTPSOption { return func(c *HTTPSConfig) { c.Skip = fn } }
func HTTPSErrorHandler(fn func(c vayu.Ctx, err error) error) HTTPSOption {
	return func(c *HTTPSConfig) { c.ErrorHandler = fn }
}
func HTTPSEnabled(v bool) HTTPSOption        { return func(c *HTTPSConfig) { c.Enabled = &v } }
func HTTPSProtoHeader(v string) HTTPSOption  { return func(c *HTTPSConfig) { c.ProtoHeader = v } }
func HTTPSProtoValue(v string) HTTPSOption   { return func(c *HTTPSConfig) { c.ProtoValue = v } }
func HTTPSScheme(v string) HTTPSOption       { return func(c *HTTPSConfig) { c.Scheme = v } }

// HTTPSRedirect redirects http -> https (behind proxy aware).
func HTTPSRedirect(opts ...HTTPSOption) vayu.Middleware {
	cfg := HTTPSConfig{Status: 301, ProtoHeader: "X-Forwarded-Proto", ProtoValue: "http", Scheme: "https"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			protoHeader, protoValue, scheme := cfg.ProtoHeader, cfg.ProtoValue, cfg.Scheme
			if protoHeader == "" {
				protoHeader = "X-Forwarded-Proto"
			}
			if protoValue == "" {
				protoValue = "http"
			}
			if scheme == "" {
				scheme = "https"
			}
			if !cfg.Skipped(c) && c.Get(protoHeader) == protoValue {
				return c.Redirect(scheme+"://"+c.Host()+c.Path(), cfg.Status)
			}
			return next(c)
		}
	}
}

type WWWConfig struct {
	base.Config
	ToWWW  bool
	Status int
	Scheme string
	Prefix string
}

type WWWOption func(*WWWConfig)

func WWWToWWW(v bool) WWWOption              { return func(c *WWWConfig) { c.ToWWW = v } }
func WWWStatus(v int) WWWOption              { return func(c *WWWConfig) { c.Status = v } }
func WWWSkip(fn func(c vayu.Ctx) bool) WWWOption { return func(c *WWWConfig) { c.Skip = fn } }
func WWWErrorHandler(fn func(c vayu.Ctx, err error) error) WWWOption {
	return func(c *WWWConfig) { c.ErrorHandler = fn }
}
func WWWEnabled(v bool) WWWOption   { return func(c *WWWConfig) { c.Enabled = &v } }
func WWWScheme(v string) WWWOption  { return func(c *WWWConfig) { c.Scheme = v } }
func WWWPrefix(v string) WWWOption  { return func(c *WWWConfig) { c.Prefix = v } }

// WWWRedirect canonicalizes www/non-www.
func WWWRedirect(toWWW bool, opts ...WWWOption) vayu.Middleware {
	cfg := WWWConfig{ToWWW: toWWW, Status: 301, Scheme: "https", Prefix: "www."}
	for _, o := range opts {
		o(&cfg)
	}
	toWWW = cfg.ToWWW
	scheme, prefix := cfg.Scheme, cfg.Prefix
	if scheme == "" {
		scheme = "https"
	}
	if prefix == "" {
		prefix = "www."
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			host := c.Host()
			if toWWW && !strings.HasPrefix(host, prefix) {
				return c.Redirect(scheme+"://"+prefix+host+c.Path(), cfg.Status)
			}
			if !toWWW && strings.HasPrefix(host, prefix) {
				return c.Redirect(scheme+"://"+strings.TrimPrefix(host, prefix)+c.Path(), cfg.Status)
			}
			return next(c)
		}
	}
}

type TrailingSlashConfig struct {
	base.Config
	Add    bool
	Status int
}

type TrailingSlashOption func(*TrailingSlashConfig)

func TrailingSlashAdd(v bool) TrailingSlashOption    { return func(c *TrailingSlashConfig) { c.Add = v } }
func TrailingSlashStatus(v int) TrailingSlashOption  { return func(c *TrailingSlashConfig) { c.Status = v } }
func TrailingSlashSkip(fn func(c vayu.Ctx) bool) TrailingSlashOption {
	return func(c *TrailingSlashConfig) { c.Skip = fn }
}
func TrailingSlashErrorHandler(fn func(c vayu.Ctx, err error) error) TrailingSlashOption {
	return func(c *TrailingSlashConfig) { c.ErrorHandler = fn }
}
func TrailingSlashEnabled(v bool) TrailingSlashOption {
	return func(c *TrailingSlashConfig) { c.Enabled = &v }
}

// TrailingSlashRedirect enforces trailing slash policy.
func TrailingSlashRedirect(add bool, opts ...TrailingSlashOption) vayu.Middleware {
	cfg := TrailingSlashConfig{Add: add, Status: 301}
	for _, o := range opts {
		o(&cfg)
	}
	add = cfg.Add
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			p := c.Path()
			if add && !strings.HasSuffix(p, "/") && !strings.Contains(p, ".") {
				return c.Redirect(p+"/", cfg.Status)
			}
			if !add && len(p) > 1 && strings.HasSuffix(p, "/") {
				return c.Redirect(strings.TrimSuffix(p, "/"), cfg.Status)
			}
			return next(c)
		}
	}
}
