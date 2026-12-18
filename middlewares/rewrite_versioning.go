package middlewares

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/oarkflow/vayu"
)

// ---- vayu.Route rewrite + important middlewares ----

// Rewrite rewrites request path before routing downstream handlers.
// Rules: exact map or regex with $1 capture substitution.
func Rewrite(rules map[string]string, opts ...RewriteOption) vayu.Middleware {
	cfg := RewriteConfig{Rules: rules}
	for _, o := range opts {
		o(&cfg)
	}
	rules = cfg.Rules
	type rule struct {
		re  *regexp.Regexp
		dst string
	}
	var compiled []rule
	for src, dst := range rules {
		if strings.Contains(src, "(") {
			compiled = append(compiled, rule{regexp.MustCompile("^" + src + "$"), dst})
		}
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			cc := c
			dst := ""
			if d, ok := rules[cc.Path()]; ok {
				dst = d
			} else {
				for _, r := range compiled {
					if r.re.MatchString(cc.Path()) {
						dst = r.re.ReplaceAllString(cc.Path(), r.dst)
						break
					}
				}
			}
			if dst != "" {
				if cfg.Status > 0 {
					// Status set: external redirect instead of
					// internal path rewrite.
					return c.Redirect(dst, cfg.Status)
				}
				cc.SetPath(dst)
			}
			return next(c)
		}
	}
}

// HTTPSRedirect redirects http -> https (behind proxy aware).
func HTTPSRedirect(opts ...HTTPSRedirectOption) vayu.Middleware {
	cfg := HTTPSRedirectConfig{Status: 301, ProtoHeader: "X-Forwarded-Proto", ProtoValue: "http", Scheme: "https"}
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
			if !cfg.skipped(c) && c.Get(protoHeader) == protoValue {
				return c.Redirect(scheme+"://"+c.Host()+c.Path(), cfg.Status)
			}
			return next(c)
		}
	}
}

// WWWRedirect canonicalizes www/non-www.
func WWWRedirect(toWWW bool, opts ...WWWRedirectOption) vayu.Middleware {
	cfg := WWWRedirectConfig{ToWWW: toWWW, Status: 301, Scheme: "https", Prefix: "www."}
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
			if cfg.skipped(c) {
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

// TrailingSlashRedirect enforces trailing slash policy.
func TrailingSlashRedirect(add bool, opts ...TrailingSlashRedirectOption) vayu.Middleware {
	cfg := TrailingSlashRedirectConfig{Add: add, Status: 301}
	for _, o := range opts {
		o(&cfg)
	}
	add = cfg.Add
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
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

// MethodOverride allows _method form field / X-HTTP-Method-Override.
func MethodOverride(opts ...MethodOverrideOption) vayu.Middleware {
	cfg := MethodOverrideConfig{Header: "X-HTTP-Method-Override", FormField: "_method", SourceMethods: []string{"POST"}}
	for _, o := range opts {
		o(&cfg)
	}
	sourceMethods := cfg.SourceMethods
	if len(sourceMethods) == 0 {
		sourceMethods = []string{"POST"}
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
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

// BodyLimit rejects bodies over limit.
func BodyLimit(max int64, opts ...BodyLimitOption) vayu.Middleware {
	cfg := BodyLimitConfig{Max: max, Message: "request body too large"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if !cfg.skipped(c) && int64(len(c.Body())) > cfg.Max {
				status := cfg.Status
				if status == 0 {
					status = 413
				}
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}

// NoCache disables caching.
func NoCache(opts ...NoCacheOption) vayu.Middleware {
	cfg := NoCacheConfig{Value: "no-store, no-cache, must-revalidate", Header: "Cache-Control"}
	for _, o := range opts {
		o(&cfg)
	}
	// Forward Skip/Enabled/ErrorHandler/header — previously dropped.
	return CacheControl(cfg.Value,
		CacheControlHeader(cfg.Header),
		CacheControlSkip(cfg.Skip),
		CacheControlErrorHandler(cfg.ErrorHandler),
		func(c *CacheControlConfig) { c.Enabled = cfg.Enabled },
	)
}

// ResponseTime adds X-Response-Time header.
func ResponseTime(opts ...ResponseTimeOption) vayu.Middleware {
	cfg := ResponseTimeConfig{Header: "X-Response-Time", Suffix: "ms"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			start := time.Now()
			err := next(c)
			c.Set(cfg.Header, fmt.Sprintf("%d%s", time.Since(start).Milliseconds(), cfg.Suffix))
			return err
		}
	}
}

// RealIP resolves client IP from trusted proxy headers into Locals.
func RealIP(trusted ...string) vayu.Middleware {
	return RealIPWithConfig(RealIPConfig{Trusted: trusted})
}
func RealIPWithConfig(cfg RealIPConfig, opts ...RealIPOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "real_ip"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			c.Locals(cfg.LocalsKey, c.IP(cfg.Trusted...))
			return next(c)
		}
	}
}

// ---- API versioning lifecycle ----
//
// Version routing: /v1/users, /v2/users via app.VersionGroup.
// Lifecycle: Deprecate(version, sunsetDate) adds Deprecation/Sunset
// headers (RFC 8594) + Link to successor; after sunset -> 410 Gone.
// Header versioning: Accept-Version / X-API-Version negotiation.

type VersionInfo struct {
	Version    string
	Deprecated bool
	Sunset     time.Time
	Successor  string // URL of successor version
}

var apiVersions = map[string]*VersionInfo{}

// RegisterVersion declares an API version lifecycle.
func RegisterVersion(info VersionInfo) {
	apiVersions[info.Version] = &info
}

// Deprecate marks a version deprecated with sunset date.
func Deprecate(version string, sunset time.Time, successor string) {
	apiVersions[version] = &VersionInfo{
		Version: version, Deprecated: true, Sunset: sunset, Successor: successor,
	}
}

// VersionMiddleware enforces lifecycle for /vN/ paths + header versions.
func VersionMiddleware(opts ...VersionOption) vayu.Middleware {
	cfg := VersionConfig{Header: "X-API-Version", LocalsKey: "api_version", DeprecationHeader: "Deprecation", SunsetHeader: "Sunset", LinkHeader: "Link", Status: 410}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			version := ""
			parts := strings.Split(strings.Trim(c.Path(), "/"), "/")
			if len(parts) > 0 && len(parts[0]) > 1 && parts[0][0] == 'v' {
				version = parts[0]
			}
			if v := c.Get(cfg.Header); v != "" {
				version = "v" + strings.TrimPrefix(v, "v")
			}
			if version != "" {
				localsKey := cfg.LocalsKey
				if localsKey == "" {
					localsKey = "api_version"
				}
				c.Locals(localsKey, version)
				c.Set(cfg.Header, version)
				if info, ok := apiVersions[version]; ok && info.Deprecated {
					if cfg.DeprecationHeader != "-" && cfg.DeprecationHeader != "" {
						c.Set(cfg.DeprecationHeader, "true")
					}
					if !info.Sunset.IsZero() {
						if cfg.SunsetHeader != "-" && cfg.SunsetHeader != "" {
							c.Set(cfg.SunsetHeader, info.Sunset.UTC().Format(time.RFC1123))
						}
						if time.Now().After(info.Sunset) {
							msg := cfg.Message
							if msg == "" {
								msg = "API version " + version + " sunset; use " + info.Successor
							} else if strings.Contains(msg, "%s") {
								msg = fmt.Sprintf(msg, version, info.Successor)
							}
							status := cfg.Status
							if status == 0 {
								status = 410
							}
							return cfg.fail(c, vayu.Err(status, msg))
						}
					}
					if info.Successor != "" && cfg.LinkHeader != "-" && cfg.LinkHeader != "" {
						c.Set(cfg.LinkHeader, "<"+info.Successor+">; rel=\"successor-version\"")
					}
				}
			}
			return next(c)
		}
	}
}

// VersionGroup returns a route group under /vN.
func VersionGroup(a *vayu.App, version string) *vayu.Group {
	return a.Group("/" + strings.TrimPrefix(version, "/"))
}
