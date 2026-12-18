package harden

import (
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/apikey"
	"github.com/oarkflow/vayu/middlewares/base"
	"github.com/oarkflow/vayu/middlewares/botguard"
	"github.com/oarkflow/vayu/middlewares/csrf"
	"github.com/oarkflow/vayu/middlewares/jwtauth"
	"github.com/oarkflow/vayu/middlewares/ratelimit"
	"github.com/oarkflow/vayu/middlewares/securityheaders"
)

var hardenedApps sync.Map

type Config struct {
	Secret         string
	Skip           func(c vayu.Ctx) bool
	APIKeys        *apikey.APIKeyStore
	RateLimit      int
	RateWindow     time.Duration
	MaxBody        int64
	SessionTTL     time.Duration
	IdleTTL        time.Duration
	SecureCookies  bool
	SameSite       string
	CookieName     string
	Store          vayu.Store
	LoginPath      string
	Message        string
	APIKeyHeader   string
	AuthHeader     string
	BearerScheme   string
	UserLocalsKey  string
	OwnerLocalsKey string
	AuthMethodKey  string
	JWTLocalsKey   string
	SessionUserKey string
	APIPrefix      string
	Status         int
	AcceptHeader   string
	JSONAccept     string
}

// Harden enables hardened security mode on a.
func New(a *vayu.App, cfg Config) *vayu.App {
	if cfg.RateLimit == 0 {
		cfg.RateLimit = 300
	}
	if cfg.MaxBody == 0 {
		cfg.MaxBody = 1 << 20
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 24 * time.Hour
	}
	if cfg.RateWindow == 0 {
		cfg.RateWindow = time.Minute
	}
	if cfg.IdleTTL == 0 {
		cfg.IdleTTL = 2 * time.Hour
	}
	if cfg.SameSite == "" {
		cfg.SameSite = "Lax"
	}
	if cfg.LoginPath == "" {
		cfg.LoginPath = "/login"
	}
	if cfg.Message == "" {
		cfg.Message = "authentication required"
	}
	if cfg.APIKeyHeader == "" {
		cfg.APIKeyHeader = "X-API-Key"
	}
	if cfg.AuthHeader == "" {
		cfg.AuthHeader = "Authorization"
	}
	if cfg.BearerScheme == "" {
		cfg.BearerScheme = "Bearer"
	}
	if cfg.UserLocalsKey == "" {
		cfg.UserLocalsKey = "user_id"
	}
	if cfg.OwnerLocalsKey == "" {
		cfg.OwnerLocalsKey = "api_owner"
	}
	if cfg.AuthMethodKey == "" {
		cfg.AuthMethodKey = "auth_method"
	}
	if cfg.JWTLocalsKey == "" {
		cfg.JWTLocalsKey = "jwt"
	}
	if cfg.SessionUserKey == "" {
		cfg.SessionUserKey = "user_id"
	}
	if cfg.APIPrefix == "" {
		cfg.APIPrefix = "/api/"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	if cfg.AcceptHeader == "" {
		cfg.AcceptHeader = "Accept"
	}
	if cfg.JSONAccept == "" {
		cfg.JSONAccept = "application/json"
	}
	a.SetServerHeader("-")
	hardenedApps.Store(a, cfg)

	a.Use(securityheaders.New(securityheaders.Config{
		CrossOriginOpener:   "same-origin",
		CrossOriginResource: "same-origin",
	}))
	a.Use(botguard.New())
	a.Use(ratelimit.PerIP(cfg.RateLimit, cfg.RateWindow))
	a.Use(a.Sessions(vayu.SessionConfig{
		Store: cfg.Store, Secret: cfg.Secret, TTL: cfg.SessionTTL,
		IdleTTL: cfg.IdleTTL, Rolling: true, CookieName: cfg.CookieName,
		Secure: cfg.SecureCookies, SameSite: cfg.SameSite,
	}))
	a.Use(csrf.New())
	a.Use(requireAuth(a, cfg))
	return a
}

func requireAuth(a *vayu.App, cfg Config) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.RouteSkipsAuth() {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			if uid := c.Sess().Get(cfg.SessionUserKey); uid != nil {
				c.Locals(cfg.UserLocalsKey, uid)
				c.Locals(cfg.AuthMethodKey, "session")
				return next(c)
			}
			if cfg.APIKeys != nil {
				key := c.Get(cfg.APIKeyHeader)
				if owner, ok := cfg.APIKeys.Verify(key); ok && key != "" {
					c.Locals(cfg.OwnerLocalsKey, owner)
					c.Locals(cfg.AuthMethodKey, "api_key")
					return next(c)
				}
			}
			if cfg.Secret != "" {
				token := strings.TrimPrefix(c.Get(cfg.AuthHeader), cfg.BearerScheme+" ")
				if token != "" && token != c.Get(cfg.AuthHeader) {
					if claims, err := jwtauth.JWTVerify(cfg.Secret, token); err == nil {
						c.Locals(cfg.JWTLocalsKey, claims)
						c.Locals(cfg.UserLocalsKey, claims["sub"])
						c.Locals(cfg.AuthMethodKey, "jwt")
						return next(c)
					}
				}
			}
			a.Logger().Warn("auth denied", vayu.Map{
				"path": c.Path(), "method": c.Method(), "ip": c.RemoteIP(),
			})
			a.Metrics().Inc("auth_denied_total", vayu.Map{"path": c.Path()})
			if strings.HasPrefix(c.Path(), cfg.APIPrefix) ||
				strings.Contains(c.Get(cfg.AcceptHeader), cfg.JSONAccept) {
				return vayu.Err(cfg.Status, cfg.Message)
			}
			return c.Redirect(cfg.LoginPath)
		}
	}
}

func IsHardened(a *vayu.App) bool { _, ok := hardenedApps.Load(a); return ok }

func LoginUser(c vayu.Ctx, userID any) { LoginUserWithKey(c, userID, "user_id", "login_at") }

func LoginUserWithKey(c vayu.Ctx, userID any, userKey, loginAtKey string) {
	sess := c.Sess()
	sess.Regenerate()
	sess.Set(userKey, userID)
	if loginAtKey != "" {
		sess.Set(loginAtKey, time.Now().Unix())
	}
}

func LogoutUser(c vayu.Ctx) { LogoutUserCookies(c, "vayu_session", "remember") }

func LogoutUserCookies(c vayu.Ctx, cookieNames ...string) {
	c.Sess().Destroy()
	for _, name := range cookieNames {
		c.ClearCookie(name)
	}
}

func CurrentUser(c vayu.Ctx) any { return CurrentUserWithKey(c, "user_id") }

func CurrentUserWithKey(c vayu.Ctx, key string) any {
	if uid := c.Locals(key); uid != nil {
		return uid
	}
	return c.Sess().Get(key)
}

type RequireAuthConfig struct {
	base.Config
	Message        string
	RedirectPath   string
	Status         int
	UserLocalsKey  string
	OwnerLocalsKey string
}

type RequireAuthOption func(*RequireAuthConfig)

func RequireAuthMessage(v string) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.Message = v }
}
func RequireAuthRedirectPath(v string) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.RedirectPath = v }
}
func RequireAuthSkip(fn func(c vayu.Ctx) bool) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.Skip = fn }
}
func RequireAuthErrorHandler(fn func(c vayu.Ctx, err error) error) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.ErrorHandler = fn }
}
func RequireAuthEnabled(v bool) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.Enabled = &v }
}
func RequireAuthStatus(v int) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.Status = v }
}
func RequireAuthUserLocalsKey(v string) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.UserLocalsKey = v }
}
func RequireAuthOwnerLocalsKey(v string) RequireAuthOption {
	return func(c *RequireAuthConfig) { c.OwnerLocalsKey = v }
}

func RequireAuth(opts ...RequireAuthOption) vayu.Middleware {
	cfg := RequireAuthConfig{Message: "authentication required", Status: 401, UserLocalsKey: "user_id", OwnerLocalsKey: "api_owner"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) || c.Locals("skip_auth") == true {
				return next(c)
			}
			userKey, ownerKey := cfg.UserLocalsKey, cfg.OwnerLocalsKey
			if userKey == "" {
				userKey = "user_id"
			}
			if ownerKey == "" {
				ownerKey = "api_owner"
			}
			authed := c.Locals(userKey) != nil || c.Locals(ownerKey) != nil
			if !authed && userKey == "user_id" {
				authed = CurrentUser(c) != nil
			}
			if !authed {
				if cfg.RedirectPath != "" {
					return c.Redirect(cfg.RedirectPath)
				}
				status := cfg.Status
				if status == 0 {
					status = 401
				}
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}

func Skip(h vayu.Handler) vayu.Handler {
	wrapped := func(c vayu.Ctx) error { return h(c) }
	vayu.RegisterSkipHandler(reflect.ValueOf(wrapped).Pointer())
	return wrapped
}

type SkipAuthConfig struct {
	base.Config
	LocalsKey string
}

type SkipAuthOption func(*SkipAuthConfig)

func SkipAuthLocalsKey(v string) SkipAuthOption {
	return func(c *SkipAuthConfig) { c.LocalsKey = v }
}
func SkipAuthSkip(fn func(c vayu.Ctx) bool) SkipAuthOption {
	return func(c *SkipAuthConfig) { c.Skip = fn }
}
func SkipAuthErrorHandler(fn func(c vayu.Ctx, err error) error) SkipAuthOption {
	return func(c *SkipAuthConfig) { c.ErrorHandler = fn }
}
func SkipAuthEnabled(v bool) SkipAuthOption {
	return func(c *SkipAuthConfig) { c.Enabled = &v }
}

func SkipAuthMiddleware(opts ...SkipAuthOption) vayu.Middleware {
	cfg := SkipAuthConfig{LocalsKey: "skip_auth"}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "skip_auth"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			c.Locals(cfg.LocalsKey, true)
			return next(c)
		}
	}
}

func SkipRoute(a *vayu.App, method, path string) *vayu.App {
	for _, rt := range a.Routes() {
		if rt.Method == method && rt.Pattern == path {
			rt.SkipAuth()
		}
	}
	return a
}
