package middlewares

import (
	"crypto/hmac"

	"github.com/oarkflow/vayu"
)

// CSRF middleware: double-submit cookie token, fully configurable.
//
//	CSRF(CSRFCookieName("my_csrf"), CSRFHeaderName("X-CSRF"),
//	     CSRFFormField("_token"), CSRFSameSite("Strict"), CSRFSecure(true))
func CSRF(opts ...CSRFOption) vayu.Middleware {
	cfg := CSRFConfig{
		CookieName: "vayu_csrf", HeaderName: "X-CSRF-Token",
		FormField: "_csrf", SameSite: "Lax", Path: "/", LocalsKey: "csrf",
	}
	for _, o := range opts {
		o(&cfg)
	}
	return CSRFWithConfig(cfg)
}

// CSRFWithConfig is the config-struct form.
func CSRFWithConfig(cfg CSRFConfig, opts ...CSRFOption) vayu.Middleware {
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
			if cfg.skipped(c) {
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
			// Token-authenticated API calls are not CSRF-able.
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
				return cfg.fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			return next(c)
		}
	}
}
