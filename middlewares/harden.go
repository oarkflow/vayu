package middlewares

import (
	"reflect"
	"strings"
	"time"

	"github.com/oarkflow/vayu"
)

// ---- Hardened security mode ----
//
// One flag secures the entire application:
//
//	app := vayu.New(vayu.Config{Hardened: true, AuthSecret: "..."})
//
// or app.Harden(vayu.HardenConfig{...}) after creation.
//
// Hardened mode applies, to EVERY route (pages + API):
//   - Security headers (CSP, HSTS, frame deny, nosniff, COOP/CORP)
//   - Bot/scanner guard
//   - Rate limiting (per IP) + body size cap
//   - CSRF double-submit on state-changing methods (cookie auth)
//   - Sessions with signed, HttpOnly, SameSite=Lax cookies
//   - DEFAULT-DENY authentication: every endpoint requires a valid
//     session OR API key OR JWT, except routes wrapped in Skip()
//   - Audit logging of auth failures
//   - Server header removed, error details hidden in 5xx

type HardenConfig struct {
	Secret         string                // session signing + JWT secret (required)
	Skip           func(c vayu.Ctx) bool // optional skipper bypassing auth
	APIKeys        *APIKeyStore
	RateLimit      int           // per IP per minute (default 300)
	RateWindow     time.Duration // default 1m
	MaxBody        int64         // default 1 MiB
	SessionTTL     time.Duration // default 24h
	IdleTTL        time.Duration // default 2h
	SecureCookies  bool          // set true behind HTTPS
	SameSite       string        // session cookie SameSite (default Lax)
	CookieName     string        // session cookie name (default vayu_session)
	Store          vayu.Store
	LoginPath      string // browser redirect when unauthenticated (default /login)
	Message        string // API 401 message (default authentication required)
	APIKeyHeader   string // default X-API-Key
	AuthHeader     string // default Authorization
	BearerScheme   string // default Bearer
	UserLocalsKey  string // default user_id
	OwnerLocalsKey string // default api_owner
	AuthMethodKey  string // default auth_method
	JWTLocalsKey   string // default jwt
	SessionUserKey string // session key holding user id (default user_id)
	APIPrefix      string // paths with this prefix get 401 JSON (default /api/)
	Status         int    // API denial status (default 401)
	AcceptHeader   string // default Accept
	JSONAccept     string // substring meaning API client (default application/json)
}

// Harden enables hardened mode. Call before registering routes
// (middleware order: harden first). vayu.Config{Hardened:true} calls this
// automatically in New() with defaults + AuthSecret.
func Harden(a *vayu.App, cfg HardenConfig) *vayu.App {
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

	a.Use(SecurityHeaders(SecurityHeadersConfig{
		CrossOriginOpener:   "same-origin",
		CrossOriginResource: "same-origin",
	}))
	a.Use(BotGuard())
	a.Use(PerIPRateLimit(cfg.RateLimit, cfg.RateWindow))
	a.Use(a.Sessions(vayu.SessionConfig{
		Store: cfg.Store, Secret: cfg.Secret, TTL: cfg.SessionTTL,
		IdleTTL: cfg.IdleTTL, Rolling: true, CookieName: cfg.CookieName,
		Secure: cfg.SecureCookies, SameSite: cfg.SameSite,
	}))
	a.Use(CSRF())
	a.Use(requireAuth(a, cfg))
	return a
}

// requireAuth: default-deny. Auth via session user_id, API key, or JWT.
func requireAuth(a *vayu.App, cfg HardenConfig) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			// Skip middleware: route marked via vayu.Skip(handler)
			// or route.SkipAuth(), or HardenConfig.Skip skipper.
			if c.RouteSkipsAuth() {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			// 1. session auth
			if uid := c.Sess().Get(cfg.SessionUserKey); uid != nil {
				c.Locals(cfg.UserLocalsKey, uid)
				c.Locals(cfg.AuthMethodKey, "session")
				return next(c)
			}
			// 2. API key
			if cfg.APIKeys != nil {
				key := c.Get(cfg.APIKeyHeader)
				if owner, ok := cfg.APIKeys.Verify(key); ok && key != "" {
					c.Locals(cfg.OwnerLocalsKey, owner)
					c.Locals(cfg.AuthMethodKey, "api_key")
					return next(c)
				}
			}
			// 3. JWT bearer
			if cfg.Secret != "" {
				token := strings.TrimPrefix(c.Get(cfg.AuthHeader), cfg.BearerScheme+" ")
				if token != "" && token != c.Get(cfg.AuthHeader) {
					if claims, err := JWTVerify(cfg.Secret, token); err == nil {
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
			// API -> 401 JSON; browser page -> redirect to login if public
			if strings.HasPrefix(c.Path(), cfg.APIPrefix) ||
				strings.Contains(c.Get(cfg.AcceptHeader), cfg.JSONAccept) {
				return vayu.Err(cfg.Status, cfg.Message)
			}
			return c.Redirect(cfg.LoginPath)
		}
	}
}

// IsHardened reports hardened mode.
func IsHardened(a *vayu.App) bool { _, ok := hardenedApps.Load(a); return ok }

// LoginUser establishes an authenticated session (regenerates ID).
func LoginUser(c vayu.Ctx, userID any) { LoginUserWithKey(c, userID, "user_id", "login_at") }

// LoginUserWithKey is LoginUser with custom session keys.
func LoginUserWithKey(c vayu.Ctx, userID any, userKey, loginAtKey string) {
	sess := c.Sess()
	sess.Regenerate()
	sess.Set(userKey, userID)
	if loginAtKey != "" {
		sess.Set(loginAtKey, time.Now().Unix())
	}
}

// LogoutUser destroys the session.
func LogoutUser(c vayu.Ctx) { LogoutUserCookies(c, "vayu_session", "remember") }

// LogoutUserCookies is LogoutUser with custom cookie names to clear.
func LogoutUserCookies(c vayu.Ctx, cookieNames ...string) {
	c.Sess().Destroy()
	for _, name := range cookieNames {
		c.ClearCookie(name)
	}
}

// CurrentUser returns authenticated user id or nil.
func CurrentUser(c vayu.Ctx) any { return CurrentUserWithKey(c, "user_id") }

// CurrentUserWithKey is CurrentUser with a custom locals/session key.
func CurrentUserWithKey(c vayu.Ctx, key string) any {
	if uid := c.Locals(key); uid != nil {
		return uid
	}
	return c.Sess().Get(key)
}

// RequireAuth is standalone default-deny middleware for a route group.
func RequireAuth(opts ...RequireAuthOption) vayu.Middleware {
	cfg := RequireAuthConfig{Message: "authentication required", Status: 401, UserLocalsKey: "user_id", OwnerLocalsKey: "api_owner"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) || c.Locals("skip_auth") == true {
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
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}

// ---- Skip middleware ----
//
// Mark a route public (skip hardened auth) by wrapping its handler:
//
//	app.Get("/login", vayu.Skip(loginHandler))
//	app.Post("/login", vayu.Skip(loginSubmit))
//
// or chain: app.Get("/login", h).SkipAuth()
// Everything not skipped requires authentication in hardened mode.

// Skip wraps a handler marking its route as public (auth skipped).
func Skip(h vayu.Handler) vayu.Handler {
	wrapped := func(c vayu.Ctx) error { return h(c) }
	vayu.RegisterSkipHandler(reflect.ValueOf(wrapped).Pointer())
	return wrapped
}

// SkipAuthMiddleware marks requests passing through it as auth-skipped
// for downstream RequireAuth checks (route pipeline use).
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
			if cfg.skipped(c) {
				return next(c)
			}
			c.Locals(cfg.LocalsKey, true)
			return next(c)
		}
	}
}

// SkipRoute marks an already-registered route public (e.g. health).
func SkipRoute(a *vayu.App, method, path string) *vayu.App {
	for _, rt := range a.Routes() {
		if rt.Method == method && rt.Pattern == path {
			rt.SkipAuth()
		}
	}
	return a
}
