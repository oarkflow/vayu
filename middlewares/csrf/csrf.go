package csrf

import (
	"crypto/hmac"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

// Config configures CSRF double-submit cookie middleware.
type Config struct {
	base.Config
	CookieName  string
	HeaderName  string
	FormField   string
	SameSite    string
	Secure      bool
	Path        string
	Domain      string
	MaxAge      int
	LocalsKey   string
	Message     string   // default "CSRF token mismatch"
	Status      int      // default 403
	SafeMethods []string // default GET, HEAD, OPTIONS
	AuthHeaders []string // requests carrying any are exempt; default Authorization, X-API-Key
}

type Option func(*Config)

func CookieName(v string) Option            { return func(c *Config) { c.CookieName = v } }
func HeaderName(v string) Option            { return func(c *Config) { c.HeaderName = v } }
func FormField(v string) Option             { return func(c *Config) { c.FormField = v } }
func SameSite(v string) Option              { return func(c *Config) { c.SameSite = v } }
func Secure(v bool) Option                  { return func(c *Config) { c.Secure = v } }
func Path(v string) Option                  { return func(c *Config) { c.Path = v } }
func Domain(v string) Option                { return func(c *Config) { c.Domain = v } }
func MaxAge(v int) Option                   { return func(c *Config) { c.MaxAge = v } }
func LocalsKey(v string) Option             { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option  { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option            { return func(c *Config) { c.Enabled = &v } }
func Message(v string) Option          { return func(c *Config) { c.Message = v } }
func Status(v int) Option              { return func(c *Config) { c.Status = v } }
func SafeMethods(v []string) Option    { return func(c *Config) { c.SafeMethods = v } }
func AuthHeaders(v []string) Option    { return func(c *Config) { c.AuthHeaders = v } }

// CSRF middleware: double-submit cookie token, fully configurable.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{
		CookieName: "vayu_csrf", HeaderName: "X-CSRF-Token",
		FormField: "_csrf", SameSite: "Lax", Path: "/", LocalsKey: "csrf",
	}
	for _, o := range opts {
		o(&cfg)
	}
	return NewWithConfig(cfg)
}

// CSRFWithConfig is the config-struct form.
func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "vayu_csrf"
	}
	if cfg.HeaderName == "" {
		cfg.HeaderName = "X-CSRF-Token"
	}
	if cfg.FormField == "" {
		cfg.FormField = "_csrf"
	}
	if cfg.SameSite == "" {
		cfg.SameSite = "Lax"
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "csrf"
	}
	if cfg.Message == "" {
		cfg.Message = "CSRF token mismatch"
	}
	if cfg.Status == 0 {
		cfg.Status = 403
	}
	if len(cfg.SafeMethods) == 0 {
		cfg.SafeMethods = []string{"GET", "HEAD", "OPTIONS"}
	}
	if cfg.AuthHeaders == nil {
		cfg.AuthHeaders = []string{"Authorization", "X-API-Key"}
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			token := c.Cookie(cfg.CookieName)
			if token == "" {
				token = vayu.RandomToken()
				c.SetCookieOpts(cfg.CookieName, token, vayu.CookieOptions{
					SameSite: cfg.SameSite, Secure: cfg.Secure,
					Path: cfg.Path, Domain: cfg.Domain, MaxAge: cfg.MaxAge,
				})
			}
			c.Locals(cfg.LocalsKey, token)
			for _, m := range cfg.SafeMethods {
				if c.Method() == m {
					return next(c)
				}
			}
			for _, h := range cfg.AuthHeaders {
				if h != "" && c.Get(h) != "" {
					return next(c)
				}
			}
			sent := c.Get(cfg.HeaderName)
			if sent == "" {
				sent = c.FormValue(cfg.FormField)
			}
			if !hmac.Equal([]byte(sent), []byte(token)) {
				return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			return next(c)
		}
	}
}
