package cors

import (
	"fmt"
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type Config struct {
	base.Config
	Origins             []string
	Methods             string
	Headers             string
	ExposedHeaders      string
	Credentials         bool
	MaxAge              int
	PreflightStatus     int
	AllowOriginFunc     func(origin string) bool
	AllowPrivateNetwork bool
}

type Option func(*Config)

func Origins(v []string) Option            { return func(c *Config) { c.Origins = v } }
func Methods(v string) Option              { return func(c *Config) { c.Methods = v } }
func Headers(v string) Option              { return func(c *Config) { c.Headers = v } }
func ExposedHeaders(v string) Option       { return func(c *Config) { c.ExposedHeaders = v } }
func Credentials(v bool) Option            { return func(c *Config) { c.Credentials = v } }
func MaxAge(v int) Option                  { return func(c *Config) { c.MaxAge = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option        { return func(c *Config) { c.Enabled = &v } }
func PreflightStatus(v int) Option { return func(c *Config) { c.PreflightStatus = v } }
func AllowOriginFunc(v func(string) bool) Option {
	return func(c *Config) { c.AllowOriginFunc = v }
}
func AllowPrivateNetwork(v bool) Option {
	return func(c *Config) { c.AllowPrivateNetwork = v }
}

// CORS adds permissive-by-default CORS headers and answers preflight.
func New(origins ...string) vayu.Middleware {
	return NewWithConfig(Config{Origins: origins})
}

// NewWithConfig is the fully configurable CORS middleware.
//
// Allow-Origin is always a single value: "*" when no origins are
// configured (or "*" is listed) and credentials are off, otherwise the
// request's Origin echoed back only if it exactly matches a configured
// origin, with "Vary: Origin". Combining credentials with a wildcard is a
// configuration error and panics at startup rather than reflecting any
// origin. Preflight-only headers are sent on preflight responses only.
func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	anyOrigin := len(cfg.Origins) == 0 && cfg.AllowOriginFunc == nil
	allowed := map[string]struct{}{}
	var patterns []string // wildcard subdomains: https://*.example.com
	for _, o := range cfg.Origins {
		o = strings.TrimSpace(o)
		if o == "*" {
			anyOrigin = true
			continue
		}
		if strings.Contains(o, "://*.") {
			patterns = append(patterns, o)
			continue
		}
		allowed[o] = struct{}{}
	}
	staticOrigin := ""
	if !anyOrigin && len(allowed) == 1 && len(patterns) == 0 && cfg.AllowOriginFunc == nil {
		for o := range allowed {
			staticOrigin = o // a single fixed origin needs no reflection
		}
	}
	if anyOrigin && cfg.Credentials {
		panic("cors: Credentials requires explicit Origins; wildcard origins with credentials are unsafe")
	}
	methods := cfg.Methods
	if methods == "" {
		methods = "GET, POST, PUT, PATCH, DELETE, OPTIONS, QUERY, EXCHANGE"
	}
	headers := cfg.Headers
	if headers == "" {
		headers = "Content-Type, Authorization, X-Api-Key, X-Request-Id"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			origin := c.Get("Origin")
			granted := false
			switch {
			case anyOrigin:
				c.Set("Access-Control-Allow-Origin", "*")
				granted = true
			case staticOrigin != "":
				c.Set("Access-Control-Allow-Origin", staticOrigin)
				granted = origin == "" || origin == staticOrigin
			case origin != "":
				c.Append("Vary", "Origin")
				if _, ok := allowed[origin]; ok || matchWildcardOrigin(patterns, origin) ||
					(cfg.AllowOriginFunc != nil && cfg.AllowOriginFunc(origin)) {
					c.Set("Access-Control-Allow-Origin", origin)
					granted = true
				}
			}
			preflight := c.Method() == "OPTIONS" && c.Get("Access-Control-Request-Method") != ""
			if granted {
				if cfg.ExposedHeaders != "" {
					c.Set("Access-Control-Expose-Headers", cfg.ExposedHeaders)
				}
				if cfg.Credentials {
					c.Set("Access-Control-Allow-Credentials", "true")
				}
			}
			if preflight {
				if granted {
					if cfg.AllowPrivateNetwork &&
						strings.EqualFold(c.Get("Access-Control-Request-Private-Network"), "true") {
						c.Set("Access-Control-Allow-Private-Network", "true")
					}
					c.Set("Access-Control-Allow-Methods", methods)
					c.Set("Access-Control-Allow-Headers", headers)
					if cfg.MaxAge > 0 {
						c.Set("Access-Control-Max-Age", fmt.Sprint(cfg.MaxAge))
					}
				}
				status := cfg.PreflightStatus
				if status == 0 {
					status = 204
				}
				c.Status(status)
				return nil
			}
			return next(c)
		}
	}
}

// matchWildcardOrigin matches https://*.example.com against
// https://api.example.com (one or more labels, not the bare domain).
func matchWildcardOrigin(patterns []string, origin string) bool {
	for _, pat := range patterns {
		i := strings.Index(pat, "://*.")
		scheme, suffix := pat[:i], pat[i+len("://*."):]
		j := strings.Index(origin, "://")
		if j < 0 || origin[:j] != scheme {
			continue
		}
		host := origin[j+3:]
		if strings.HasSuffix(host, "."+suffix) && len(host) > len(suffix)+1 {
			return true
		}
	}
	return false
}
