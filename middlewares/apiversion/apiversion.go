package apiversion

import (
	"fmt"
	"strings"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Header       string
	Default      string
	LocalsKey    string
	AcceptHeader string
}

type Option func(*Config)

func Header(v string) Option       { return func(c *Config) { c.Header = v } }
func Default(v string) Option      { return func(c *Config) { c.Default = v } }
func LocalsKey(v string) Option    { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option      { return func(c *Config) { c.Enabled = &v } }
func AcceptHeader(v string) Option { return func(c *Config) { c.AcceptHeader = v } }

// APIVersion extracts version from Accept or X-API-Version header into Locals.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Header: "X-API-Version", Default: "1", LocalsKey: "apiVersion", AcceptHeader: "Accept"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			v := c.Get(cfg.Header)
			if v == "" && cfg.AcceptHeader != "-" && cfg.AcceptHeader != "" {
				accept := c.Get(cfg.AcceptHeader)
				if i := strings.Index(accept, ".v"); i >= 0 {
					rest := accept[i+2:]
					end := strings.IndexAny(rest, "+; ")
					if end > 0 {
						v = rest[:end]
					}
				}
			}
			if v == "" {
				v = cfg.Default
			}
			c.Locals(cfg.LocalsKey, v)
			return next(c)
		}
	}
}

type VersionInfo struct {
	Version    string
	Deprecated bool
	Sunset     time.Time
	Successor  string
}

var apiVersions = map[string]*VersionInfo{}

func RegisterVersion(info VersionInfo) {
	apiVersions[info.Version] = &info
}

func Deprecate(version string, sunset time.Time, successor string) {
	apiVersions[version] = &VersionInfo{
		Version: version, Deprecated: true, Sunset: sunset, Successor: successor,
	}
}

type VersionConfig struct {
	base.Config
	Header            string
	LocalsKey         string
	DeprecationHeader string
	SunsetHeader      string
	LinkHeader        string
	Message           string
	Status            int
}

type VersionOption func(*VersionConfig)

func VersionHeader(v string) VersionOption       { return func(c *VersionConfig) { c.Header = v } }
func VersionSkip(fn func(c vayu.Ctx) bool) VersionOption { return func(c *VersionConfig) { c.Skip = fn } }
func VersionErrorHandler(fn func(c vayu.Ctx, err error) error) VersionOption {
	return func(c *VersionConfig) { c.ErrorHandler = fn }
}
func VersionEnabled(v bool) VersionOption           { return func(c *VersionConfig) { c.Enabled = &v } }
func VersionLocalsKey(v string) VersionOption       { return func(c *VersionConfig) { c.LocalsKey = v } }
func VersionDeprecationHeader(v string) VersionOption { return func(c *VersionConfig) { c.DeprecationHeader = v } }
func VersionSunsetHeader(v string) VersionOption  { return func(c *VersionConfig) { c.SunsetHeader = v } }
func VersionLinkHeader(v string) VersionOption    { return func(c *VersionConfig) { c.LinkHeader = v } }
func VersionMessage(v string) VersionOption       { return func(c *VersionConfig) { c.Message = v } }
func VersionStatus(v int) VersionOption           { return func(c *VersionConfig) { c.Status = v } }

// VersionMiddleware enforces lifecycle for /vN/ paths + header versions.
func VersionMiddleware(opts ...VersionOption) vayu.Middleware {
	cfg := VersionConfig{Header: "X-API-Version", LocalsKey: "api_version", DeprecationHeader: "Deprecation", SunsetHeader: "Sunset", LinkHeader: "Link", Status: 410}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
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
							return cfg.Fail(c, vayu.Err(status, msg))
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

func VersionGroup(a *vayu.App, version string) *vayu.Group {
	return a.Group("/" + strings.TrimPrefix(version, "/"))
}
