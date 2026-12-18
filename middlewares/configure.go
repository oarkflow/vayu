package middlewares

import (
	"strings"
	"time"

	"github.com/oarkflow/vayu"
)

// Configure reads middleware defaults from the app config tree
// (config/middlewares.go + .env) and returns preconfigured
// constructors. Options passed at call site still override.
//
// Every middleware with scalar parameters is covered. Keys are
// middlewares.<snake_name>.<field>, e.g.:
//
//	// config/middlewares.go
//	vayu.RegisterConfig("middlewares", vayu.Map{
//	    "csrf": vayu.Map{
//	        "cookie_name": vayu.FromEnv("CSRF_COOKIE", "vayu_csrf"),
//	        "same_site":   vayu.FromEnv("CSRF_SAMESITE", "Lax"),
//	    },
//	    "request_id": vayu.Map{
//	        "header": vayu.FromEnv("REQUEST_ID_HEADER", "X-Request-Id"),
//	    },
//	    "compress": vayu.Map{"min_bytes": 512, "level": 6},
//	    "timeout":  vayu.Map{"duration": 5 * time.Second},
//	    "logger":   vayu.Map{"format": "json"},
//	    "auth_bearer": vayu.Map{"header": "X-Auth", "scheme": "Token"},
//	})
//	mw := middlewares.Configure(app)
//	app.Use(mw.CSRF(), mw.RequestID(), mw.RateLimit(), mw.Logger(),
//	    mw.Compress(), mw.Timeout())
//
// Every constructor also honors middlewares.<name>.enabled (bool).
// Non-scalar parameters (users map, rewrite rules, validate/key/audit
// functions, stores, token/key lists) stay at the call site;
// comma-separated strings are accepted for list fields.
type Configured struct {
	app *vayu.App
}

func Configure(app *vayu.App) *Configured { return &Configured{app: app} }

func (cf *Configured) s(path, def string) string {
	return cf.app.ConfigString("middlewares."+path, def)
}
func (cf *Configured) i(path string, def int) int {
	return cf.app.ConfigInt("middlewares."+path, def)
}
func (cf *Configured) i64(path string, def int64) int64 {
	return int64(cf.app.ConfigInt("middlewares."+path, int(def)))
}
func (cf *Configured) b(path string, def bool) bool {
	return cf.app.ConfigBool("middlewares."+path, def)
}
func (cf *Configured) f(path string, def float64) float64 {
	return cf.app.ConfigFloat("middlewares."+path, def)
}
func (cf *Configured) d(path string, def time.Duration) time.Duration {
	return cf.app.ConfigDuration("middlewares."+path, def)
}
func (cf *Configured) list(path string) []string {
	v := cf.app.ConfigString("middlewares." + path)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}
func (cf *Configured) enabled(name string) *bool {
	if cf.app.ConfigHas("middlewares." + name + ".enabled") {
		v := cf.app.ConfigBool("middlewares." + name + ".enabled")
		return &v
	}
	return nil
}

func (cf *Configured) Logger(opts ...LoggerOption) vayu.Middleware {
	base := []LoggerOption{
		LoggerFormat(cf.s("logger.format", "text")),
		LoggerTimeFormat(cf.s("logger.time_format", time.RFC3339)),
		LoggerSkipPaths(cf.list("logger.skip_paths")),
		func(c *LoggerConfig) { c.Enabled = cf.enabled("logger") },
	}
	return Logger(append(base, opts...)...)
}

func (cf *Configured) Recover(opts ...RecoverOption) vayu.Middleware {
	base := []RecoverOption{
		RecoverMessage(cf.s("recover.message", "internal server error")),
		RecoverStackTrace(cf.b("recover.stack_trace", false)),
		RecoverStatus(cf.i("recover.status", 500)),
		func(c *RecoverConfig) { c.Enabled = cf.enabled("recover") },
	}
	return Recover(append(base, opts...)...)
}

func (cf *Configured) CORS(opts ...CORSOption) vayu.Middleware {
	cfg := CORSConfig{
		Methods:         cf.s("cors.methods", ""),
		Headers:         cf.s("cors.headers", ""),
		ExposedHeaders:  cf.s("cors.exposed_headers", ""),
		Credentials:     cf.b("cors.credentials", false),
		MaxAge:          cf.i("cors.max_age", 0),
		PreflightStatus: cf.i("cors.preflight_status", 204),
	}
	cfg.Enabled = cf.enabled("cors")
	if origin := cf.s("cors.origin", ""); origin != "" {
		cfg.Origins = []string{origin}
	}
	if origins := cf.list("cors.origins"); len(origins) > 0 {
		cfg.Origins = origins
	}
	return CORSWithConfig(cfg, opts...)
}

func (cf *Configured) RequestID(opts ...RequestIDOption) vayu.Middleware {
	base := []RequestIDOption{
		RequestIDHeader(cf.s("request_id.header", "X-Request-Id")),
		RequestIDLocalsKey(cf.s("request_id.locals_key", "request_id")),
		RequestIDTrustIncoming(boolPtr(cf.b("request_id.trust_incoming", true))),
		func(c *RequestIDConfig) { c.Enabled = cf.enabled("request_id") },
	}
	return RequestID(append(base, opts...)...)
}

func (cf *Configured) SecureHeaders(opts ...SecureHeadersOption) vayu.Middleware {
	base := []SecureHeadersOption{
		SecureHeadersContentTypeOptions(cf.s("secure_headers.content_type_options", "nosniff")),
		SecureHeadersFrameOptions(cf.s("secure_headers.frame_options", "SAMEORIGIN")),
		SecureHeadersReferrerPolicy(cf.s("secure_headers.referrer_policy", "no-referrer")),
		SecureHeadersHSTS(cf.s("secure_headers.hsts", "max-age=31536000; includeSubDomains")),
		SecureHeadersCSP(cf.s("secure_headers.csp", "")),
		func(c *SecureHeadersConfig) { c.Enabled = cf.enabled("secure_headers") },
	}
	return SecureHeaders(append(base, opts...)...)
}

func (cf *Configured) SecurityHeaders(opts ...SecurityHeadersOption) vayu.Middleware {
	cfg := SecurityHeadersConfig{
		CSP:                 cf.s("security_headers.csp", ""),
		HSTSMaxAge:          cf.i("security_headers.hsts_max_age", 0),
		HSTSValue:           cf.s("security_headers.hsts_value", ""),
		FrameOptions:        cf.s("security_headers.frame_options", ""),
		ReferrerPolicy:      cf.s("security_headers.referrer_policy", ""),
		PermissionsPol:      cf.s("security_headers.permissions_policy", ""),
		CrossOriginOpener:   cf.s("security_headers.cross_origin_opener", ""),
		CrossOriginEmbedder: cf.s("security_headers.cross_origin_embedder", ""),
		CrossOriginResource: cf.s("security_headers.cross_origin_resource", ""),
		ContentTypeOptions:  cf.s("security_headers.content_type_options", ""),
		XSSProtection:       cf.s("security_headers.xss_protection", ""),
	}
	cfg.Enabled = cf.enabled("security_headers")
	return SecurityHeaders(cfg, opts...)
}

func (cf *Configured) Compress(opts ...CompressOption) vayu.Middleware {
	base := []CompressOption{
		CompressMinBytes(cf.i("compress.min_bytes", 1024)),
		CompressLevel(cf.i("compress.level", -1)),
		CompressTypes(cf.list("compress.types")),
		CompressAcceptEncodingHeader(cf.s("compress.accept_encoding_header", "Accept-Encoding")),
		CompressEncoding(cf.s("compress.encoding", "gzip")),
		func(c *CompressConfig) { c.Enabled = cf.enabled("compress") },
	}
	return Compress(append(base, opts...)...)
}

func (cf *Configured) RateLimit(opts ...RateLimitOption) vayu.Middleware {
	base := []RateLimitOption{
		RateLimitMessage(cf.s("rate_limit.message", "rate limit exceeded")),
		RateLimitStatus(cf.i("rate_limit.status", 429)),
		func(c *RateLimitConfig) { c.Enabled = cf.enabled("rate_limit") },
	}
	return RateLimit(cf.i("rate_limit.limit", 300), cf.d("rate_limit.window", time.Minute), append(base, opts...)...)
}

func (cf *Configured) PerIPRateLimit(opts ...PerIPRateLimitOption) vayu.Middleware {
	base := []PerIPRateLimitOption{
		PerIPRateLimitMessage(cf.s("per_ip_rate_limit.message", "rate limit exceeded")),
		PerIPRateLimitStatus(cf.i("per_ip_rate_limit.status", 429)),
		PerIPRateLimitRetryAfter(cf.s("per_ip_rate_limit.retry_after", "1")),
		func(c *PerIPRateLimitConfig) { c.Enabled = cf.enabled("per_ip_rate_limit") },
	}
	return PerIPRateLimit(cf.i("per_ip_rate_limit.limit", 300), cf.d("per_ip_rate_limit.window", time.Minute), append(base, opts...)...)
}

func (cf *Configured) Timeout(opts ...TimeoutOption) vayu.Middleware {
	base := []TimeoutOption{
		TimeoutMessage(cf.s("timeout.message", "handler timeout")),
		TimeoutStatus(cf.i("timeout.status", 504)),
		func(c *TimeoutConfig) { c.Enabled = cf.enabled("timeout") },
	}
	return Timeout(cf.d("timeout.duration", 30*time.Second), append(base, opts...)...)
}

func (cf *Configured) CacheControl(opts ...CacheControlOption) vayu.Middleware {
	base := []CacheControlOption{
		CacheControlHeader(cf.s("cache_control.header", "Cache-Control")),
		func(c *CacheControlConfig) { c.Enabled = cf.enabled("cache_control") },
	}
	return CacheControl(cf.s("cache_control.value", "public, max-age=3600"), append(base, opts...)...)
}

func (cf *Configured) BasicAuth(users map[string]string, opts ...BasicAuthOption) vayu.Middleware {
	base := []BasicAuthOption{
		BasicAuthRealm(cf.s("basic_auth.realm", "vayu")),
		BasicAuthHeader(cf.s("basic_auth.header", "Authorization")),
		BasicAuthMessage(cf.s("basic_auth.message", "unauthorized")),
		BasicAuthStatus(cf.i("basic_auth.status", 401)),
		BasicAuthLocalsKey(cf.s("basic_auth.locals_key", "user")),
		func(c *BasicAuthConfig) { c.Enabled = cf.enabled("basic_auth") },
	}
	return BasicAuth(users, append(base, opts...)...)
}

func (cf *Configured) JWTAuth(secret string, opts ...JWTAuthOption) vayu.Middleware {
	if secret == "" {
		secret = cf.s("jwt_auth.secret", "")
	}
	base := []JWTAuthOption{
		JWTAuthHeader(cf.s("jwt_auth.header", "Authorization")),
		JWTAuthScheme(cf.s("jwt_auth.scheme", "Bearer")),
		JWTAuthLocalsKey(cf.s("jwt_auth.locals_key", "claims")),
		JWTAuthMessage(cf.s("jwt_auth.message", "unauthorized")),
		JWTAuthStatus(cf.i("jwt_auth.status", 401)),
		func(c *JWTAuthConfig) { c.Enabled = cf.enabled("jwt_auth") },
	}
	return JWTAuth(secret, append(base, opts...)...)
}

func (cf *Configured) ResponseCache(opts ...ResponseCacheOption) vayu.Middleware {
	base := []ResponseCacheOption{
		ResponseCacheHeaderName(cf.s("response_cache.header", "X-Cache")),
		ResponseCacheHitValue(cf.s("response_cache.hit_value", "HIT")),
		ResponseCacheMissValue(cf.s("response_cache.miss_value", "MISS")),
		func(c *ResponseCacheConfig) { c.Enabled = cf.enabled("response_cache") },
	}
	if methods := cf.list("response_cache.methods"); len(methods) > 0 {
		base = append(base, ResponseCacheMethods(methods))
	}
	return ResponseCache(cf.d("response_cache.ttl", time.Minute), append(base, opts...)...)
}

func (cf *Configured) Helmet(opts ...HelmetOption) vayu.Middleware {
	base := []HelmetOption{
		HelmetCSP(cf.s("helmet.csp", "default-src 'self'")),
		HelmetFrameOptions(cf.s("helmet.frame_options", "DENY")),
		HelmetHSTS(cf.s("helmet.hsts", "max-age=31536000; includeSubDomains")),
		HelmetContentTypeOptions(cf.s("helmet.content_type_options", "nosniff")),
		HelmetReferrerPolicy(cf.s("helmet.referrer_policy", "no-referrer")),
		HelmetXSSProtection(cf.s("helmet.xss_protection", "0")),
		HelmetCrossOriginOpener(cf.s("helmet.cross_origin_opener", "same-origin")),
		HelmetCrossOriginResource(cf.s("helmet.cross_origin_resource", "same-origin")),
		HelmetCrossOriginEmbedder(cf.s("helmet.cross_origin_embedder", "")),
		HelmetPermissionsPolicy(cf.s("helmet.permissions_policy", "")),
		func(c *HelmetConfig) { c.Enabled = cf.enabled("helmet") },
	}
	return Helmet(append(base, opts...)...)
}

func (cf *Configured) IPAllow(opts ...IPAllowOption) vayu.Middleware {
	cfg := IPAllowConfig{IPs: cf.list("ip_allow.ips"),
		Message: cf.s("ip_allow.message", "forbidden"), Status: cf.i("ip_allow.status", 403)}
	cfg.Enabled = cf.enabled("ip_allow")
	return IPAllowWithConfig(cfg, opts...)
}

func (cf *Configured) IPDeny(opts ...IPDenyOption) vayu.Middleware {
	cfg := IPDenyConfig{IPs: cf.list("ip_deny.ips"),
		Message: cf.s("ip_deny.message", "forbidden"), Status: cf.i("ip_deny.status", 403)}
	cfg.Enabled = cf.enabled("ip_deny")
	return IPDenyWithConfig(cfg, opts...)
}

func (cf *Configured) Maintenance(opts ...MaintenanceOption) vayu.Middleware {
	cfg := MaintenanceConfig{
		RetryAfter: cf.s("maintenance.retry_after", "60"), AllowPaths: cf.list("maintenance.allow_paths"),
		Message: cf.s("maintenance.message", "maintenance"), Status: cf.i("maintenance.status", 503),
		RetryAfterHeader: cf.s("maintenance.retry_after_header", "Retry-After"),
	}
	cfg.Enabled = cf.enabled("maintenance")
	return MaintenanceWithConfig(cfg, opts...)
}

func (cf *Configured) APIVersion(opts ...APIVersionOption) vayu.Middleware {
	base := []APIVersionOption{
		APIVersionHeader(cf.s("api_version.header", "X-API-Version")),
		APIVersionDefault(cf.s("api_version.default", "1")),
		APIVersionLocalsKey(cf.s("api_version.locals_key", "apiVersion")),
		APIVersionAcceptHeader(cf.s("api_version.accept_header", "Accept")),
		func(c *APIVersionConfig) { c.Enabled = cf.enabled("api_version") },
	}
	return APIVersion(append(base, opts...)...)
}

func (cf *Configured) AuditLog(fn func(c vayu.Ctx, status int, dur time.Duration), opts ...AuditLogOption) vayu.Middleware {
	base := []AuditLogOption{func(c *AuditLogConfig) { c.Enabled = cf.enabled("audit_log") }}
	return AuditLog(fn, append(base, opts...)...)
}

func (cf *Configured) ConcurrencyLimit(opts ...ConcurrencyLimitOption) vayu.Middleware {
	base := []ConcurrencyLimitOption{
		ConcurrencyLimitMessage(cf.s("concurrency_limit.message", "server busy")),
		ConcurrencyLimitStatus(cf.i("concurrency_limit.status", 503)),
		func(c *ConcurrencyLimitConfig) { c.Enabled = cf.enabled("concurrency_limit") },
	}
	return ConcurrencyLimit(cf.i("concurrency_limit.limit", 100), append(base, opts...)...)
}

func (cf *Configured) CSRF(opts ...CSRFOption) vayu.Middleware {
	cfg := CSRFConfig{
		CookieName: cf.s("csrf.cookie_name", "vayu_csrf"), HeaderName: cf.s("csrf.header_name", "X-CSRF-Token"),
		FormField: cf.s("csrf.form_field", "_csrf"), SameSite: cf.s("csrf.same_site", "Lax"),
		Secure: cf.b("csrf.secure", false), Path: cf.s("csrf.path", "/"), Domain: cf.s("csrf.domain", ""),
		MaxAge: cf.i("csrf.max_age", 0), LocalsKey: cf.s("csrf.locals_key", "csrf"),
		Message: cf.s("csrf.message", "CSRF token mismatch"), Status: cf.i("csrf.status", 403),
	}
	cfg.Enabled = cf.enabled("csrf")
	if v := cf.list("csrf.safe_methods"); len(v) > 0 {
		cfg.SafeMethods = v
	}
	if v := cf.list("csrf.auth_headers"); len(v) > 0 {
		cfg.AuthHeaders = v
	}
	return CSRFWithConfig(cfg, opts...)
}

func (cf *Configured) BotGuard(opts ...BotGuardOption) vayu.Middleware {
	base := []BotGuardOption{
		BotGuardMessage(cf.s("bot_guard.message", "blocked")),
		BotGuardHeader(cf.s("bot_guard.header", "User-Agent")),
		BotGuardStatus(cf.i("bot_guard.status", 403)),
		func(c *BotGuardConfig) { c.Enabled = cf.enabled("bot_guard") },
	}
	if v := cf.list("bot_guard.blocklist"); len(v) > 0 {
		base = append(base, BotGuardBlocklist(v))
	}
	return BotGuard(append(base, opts...)...)
}

func (cf *Configured) APIKeyAuth(store *APIKeyStore, opts ...APIKeyAuthOption) vayu.Middleware {
	base := []APIKeyAuthOption{
		APIKeyAuthHeader(cf.s("api_key_auth.header", "X-API-Key")),
		APIKeyAuthMessage(cf.s("api_key_auth.message", "invalid API key")),
		APIKeyAuthLocalsKey(cf.s("api_key_auth.locals_key", "api_owner")),
		APIKeyAuthStatus(cf.i("api_key_auth.status", 401)),
		APIKeyAuthFallbackHeader(cf.s("api_key_auth.fallback_header", "Authorization")),
		APIKeyAuthFallbackScheme(cf.s("api_key_auth.fallback_scheme", "Bearer")),
		func(c *APIKeyAuthConfig) { c.Enabled = cf.enabled("api_key_auth") },
	}
	return APIKeyAuth(store, append(base, opts...)...)
}

func (cf *Configured) RequireAuth(opts ...RequireAuthOption) vayu.Middleware {
	base := []RequireAuthOption{
		RequireAuthMessage(cf.s("require_auth.message", "authentication required")),
		RequireAuthRedirectPath(cf.s("require_auth.redirect_path", "")),
		RequireAuthStatus(cf.i("require_auth.status", 401)),
		RequireAuthUserLocalsKey(cf.s("require_auth.user_locals_key", "user_id")),
		RequireAuthOwnerLocalsKey(cf.s("require_auth.owner_locals_key", "api_owner")),
		func(c *RequireAuthConfig) { c.Enabled = cf.enabled("require_auth") },
	}
	return RequireAuth(append(base, opts...)...)
}

func (cf *Configured) RequirePermission(rbac *RBAC, perm string, opts ...RequirePermissionOption) vayu.Middleware {
	base := []RequirePermissionOption{
		RequirePermissionLocalsKey(cf.s("require_permission.locals_key", "role")),
		RequirePermissionMessage(cf.s("require_permission.message", "forbidden: missing %s")),
		RequirePermissionStatus(cf.i("require_permission.status", 403)),
		func(c *RequirePermissionConfig) { c.Enabled = cf.enabled("require_permission") },
	}
	return RequirePermission(rbac, perm, append(base, opts...)...)
}

func (cf *Configured) Chaos(opts ...ChaosOption) vayu.Middleware {
	base := []ChaosOption{
		ChaosMessage(cf.s("chaos.message", "chaos injected failure")),
		ChaosStatus(cf.i("chaos.status", 503)),
		func(c *ChaosConfig) { c.Enabled = cf.enabled("chaos") },
	}
	return Chaos(cf.d("chaos.latency", 0), cf.f("chaos.error_rate", 0), append(base, opts...)...)
}

func (cf *Configured) CircuitBreaker(cb *CircuitBreaker, opts ...CircuitBreakerOption) vayu.Middleware {
	base := []CircuitBreakerOption{
		CircuitBreakerThreshold(cf.i("circuit_breaker.threshold", 0)),
		CircuitBreakerReset(cf.d("circuit_breaker.reset", 0)),
		CircuitBreakerMessage(cf.s("circuit_breaker.message", "circuit open")),
		CircuitBreakerStatus(cf.i("circuit_breaker.status", 503)),
		func(c *CircuitBreakerConfig) { c.Enabled = cf.enabled("circuit_breaker") },
	}
	return cb.Middleware(append(base, opts...)...)
}

func (cf *Configured) AdaptiveConcurrency(opts ...AdaptiveConcurrencyOption) vayu.Middleware {
	base := []AdaptiveConcurrencyOption{
		AdaptiveConcurrencyMessage(cf.s("adaptive_concurrency.message", "adaptive limit")),
		AdaptiveConcurrencyStatus(cf.i("adaptive_concurrency.status", 503)),
		AdaptiveConcurrencyFastThreshold(cf.d("adaptive_concurrency.fast_threshold", 50*time.Millisecond)),
		AdaptiveConcurrencySlowThreshold(cf.d("adaptive_concurrency.slow_threshold", 500*time.Millisecond)),
		func(c *AdaptiveConcurrencyConfig) { c.Enabled = cf.enabled("adaptive_concurrency") },
	}
	return AdaptiveConcurrency(cf.i("adaptive_concurrency.initial", 100), append(base, opts...)...)
}

func (cf *Configured) Coalesce(opts ...CoalesceOption) vayu.Middleware {
	base := []CoalesceOption{func(c *CoalesceConfig) { c.Enabled = cf.enabled("coalesce") }}
	if methods := cf.list("coalesce.methods"); len(methods) > 0 {
		base = append(base, CoalesceMethods(methods))
	}
	return Coalesce(append(base, opts...)...)
}

func (cf *Configured) Rewrite(rules map[string]string, opts ...RewriteOption) vayu.Middleware {
	base := []RewriteOption{
		RewriteStatus(cf.i("rewrite.status", 0)),
		func(c *RewriteConfig) { c.Enabled = cf.enabled("rewrite") },
	}
	return Rewrite(rules, append(base, opts...)...)
}

func (cf *Configured) HTTPSRedirect(opts ...HTTPSRedirectOption) vayu.Middleware {
	base := []HTTPSRedirectOption{
		HTTPSRedirectStatus(cf.i("https_redirect.status", 301)),
		HTTPSRedirectProtoHeader(cf.s("https_redirect.proto_header", "X-Forwarded-Proto")),
		HTTPSRedirectProtoValue(cf.s("https_redirect.proto_value", "http")),
		HTTPSRedirectScheme(cf.s("https_redirect.scheme", "https")),
		func(c *HTTPSRedirectConfig) { c.Enabled = cf.enabled("https_redirect") },
	}
	return HTTPSRedirect(append(base, opts...)...)
}

func (cf *Configured) WWWRedirect(opts ...WWWRedirectOption) vayu.Middleware {
	base := []WWWRedirectOption{
		WWWRedirectStatus(cf.i("www_redirect.status", 301)),
		WWWRedirectScheme(cf.s("www_redirect.scheme", "https")),
		WWWRedirectPrefix(cf.s("www_redirect.prefix", "www.")),
		func(c *WWWRedirectConfig) { c.Enabled = cf.enabled("www_redirect") },
	}
	return WWWRedirect(cf.b("www_redirect.to_www", true), append(base, opts...)...)
}

func (cf *Configured) TrailingSlashRedirect(opts ...TrailingSlashRedirectOption) vayu.Middleware {
	base := []TrailingSlashRedirectOption{
		TrailingSlashStatus(cf.i("trailing_slash_redirect.status", 301)),
		func(c *TrailingSlashRedirectConfig) { c.Enabled = cf.enabled("trailing_slash_redirect") },
	}
	return TrailingSlashRedirect(cf.b("trailing_slash_redirect.add", false), append(base, opts...)...)
}

func (cf *Configured) MethodOverride(opts ...MethodOverrideOption) vayu.Middleware {
	base := []MethodOverrideOption{
		MethodOverrideHeader(cf.s("method_override.header", "X-HTTP-Method-Override")),
		MethodOverrideFormField(cf.s("method_override.form_field", "_method")),
		func(c *MethodOverrideConfig) { c.Enabled = cf.enabled("method_override") },
	}
	if v := cf.list("method_override.source_methods"); len(v) > 0 {
		base = append(base, MethodOverrideSourceMethods(v))
	}
	return MethodOverride(append(base, opts...)...)
}

func (cf *Configured) BodyLimit(opts ...BodyLimitOption) vayu.Middleware {
	base := []BodyLimitOption{
		BodyLimitMessage(cf.s("body_limit.message", "request body too large")),
		BodyLimitStatus(cf.i("body_limit.status", 413)),
		func(c *BodyLimitConfig) { c.Enabled = cf.enabled("body_limit") },
	}
	return BodyLimit(cf.i64("body_limit.max", 1<<20), append(base, opts...)...)
}

func (cf *Configured) NoCache(opts ...NoCacheOption) vayu.Middleware {
	base := []NoCacheOption{
		NoCacheValue(cf.s("no_cache.value", "no-store, no-cache, must-revalidate")),
		NoCacheHeader(cf.s("no_cache.header", "Cache-Control")),
		func(c *NoCacheConfig) { c.Enabled = cf.enabled("no_cache") },
	}
	return NoCache(append(base, opts...)...)
}

func (cf *Configured) ResponseTime(opts ...ResponseTimeOption) vayu.Middleware {
	base := []ResponseTimeOption{
		ResponseTimeHeader(cf.s("response_time.header", "X-Response-Time")),
		ResponseTimeSuffix(cf.s("response_time.suffix", "ms")),
		func(c *ResponseTimeConfig) { c.Enabled = cf.enabled("response_time") },
	}
	return ResponseTime(append(base, opts...)...)
}

func (cf *Configured) RealIP(opts ...RealIPOption) vayu.Middleware {
	cfg := RealIPConfig{Trusted: cf.list("real_ip.trusted"), LocalsKey: cf.s("real_ip.locals_key", "real_ip")}
	cfg.Enabled = cf.enabled("real_ip")
	return RealIPWithConfig(cfg, opts...)
}

func (cf *Configured) VersionMiddleware(opts ...VersionOption) vayu.Middleware {
	base := []VersionOption{
		VersionHeader(cf.s("version.header", "X-API-Version")),
		VersionLocalsKey(cf.s("version.locals_key", "api_version")),
		VersionMessage(cf.s("version.message", "")),
		VersionStatus(cf.i("version.status", 410)),
		func(c *VersionConfig) { c.Enabled = cf.enabled("version") },
	}
	return VersionMiddleware(append(base, opts...)...)
}

func (cf *Configured) authBearerConfig() AuthBearerConfig {
	cfg := AuthBearerConfig{
		Header: cf.s("auth_bearer.header", "Authorization"), Scheme: cf.s("auth_bearer.scheme", "Bearer"),
		Message: cf.s("auth_bearer.message", "unauthorized"), Status: cf.i("auth_bearer.status", 401),
		Challenge: cf.s("auth_bearer.challenge", ""), LocalsKey: cf.s("auth_bearer.locals_key", ""),
	}
	cfg.Enabled = cf.enabled("auth_bearer")
	return cfg
}

// AuthBearer takes tokens at call site; header/scheme/message from tree.
func (cf *Configured) AuthBearer(tokens ...string) vayu.Middleware {
	cfg := cf.authBearerConfig()
	cfg.Tokens = tokens
	return AuthBearerWithConfig(cfg)
}

// AuthBearerOpts: call-site options override the config tree.
func (cf *Configured) AuthBearerOpts(opts ...AuthBearerOption) vayu.Middleware {
	return AuthBearerWithConfig(cf.authBearerConfig(), opts...)
}

func (cf *Configured) authAPIKeyConfig() AuthAPIKeyConfig {
	cfg := AuthAPIKeyConfig{
		Header: cf.s("auth_api_key.header", "X-Api-Key"), Message: cf.s("auth_api_key.message", "unauthorized"),
		Status: cf.i("auth_api_key.status", 401), Challenge: cf.s("auth_api_key.challenge", ""),
		LocalsKey: cf.s("auth_api_key.locals_key", ""),
	}
	cfg.Enabled = cf.enabled("auth_api_key")
	return cfg
}

func (cf *Configured) AuthAPIKey(keys ...string) vayu.Middleware {
	cfg := cf.authAPIKeyConfig()
	cfg.Keys = keys
	return AuthAPIKeyWithConfig(cfg)
}

func (cf *Configured) AuthAPIKeyOpts(opts ...AuthAPIKeyOption) vayu.Middleware {
	return AuthAPIKeyWithConfig(cf.authAPIKeyConfig(), opts...)
}

func (cf *Configured) AuthFunc(validate func(c vayu.Ctx) bool, opts ...AuthFuncOption) vayu.Middleware {
	cfg := AuthFuncConfig{Validate: validate, Message: cf.s("auth_func.message", "unauthorized"),
		Status: cf.i("auth_func.status", 401), Challenge: cf.s("auth_func.challenge", "")}
	cfg.Enabled = cf.enabled("auth_func")
	return AuthFuncWithConfig(cfg, opts...)
}

func (cf *Configured) I18n(i18n I18n, opts ...I18nOption) vayu.Middleware {
	base := []I18nOption{
		I18nHeader(cf.s("i18n.header", "Accept-Language")),
		I18nLocalsKey(cf.s("i18n.locals_key", "locale")),
		I18nTranslatorKey(cf.s("i18n.translator_key", "t")),
		I18nQueryParam(cf.s("i18n.query_param", "")),
		I18nCookieName(cf.s("i18n.cookie_name", "")),
		func(c *I18nConfig) { c.Enabled = cf.enabled("i18n") },
	}
	return i18n.Middleware(append(base, opts...)...)
}

func (cf *Configured) Metering(tenantFn func(c vayu.Ctx) string, opts ...MeteringOption) vayu.Middleware {
	base := []MeteringOption{
		MeteringRequestsMetric(cf.s("metering.requests_metric", "requests")),
		MeteringBytesMetric(cf.s("metering.bytes_metric", "bytes_out")),
		func(c *MeteringConfig) { c.Enabled = cf.enabled("metering") },
	}
	return MeteringMiddleware(cf.app, tenantFn, append(base, opts...)...)
}

func (cf *Configured) SkipAuth(opts ...SkipAuthOption) vayu.Middleware {
	base := []SkipAuthOption{
		SkipAuthLocalsKey(cf.s("skip_auth.locals_key", "skip_auth")),
		func(c *SkipAuthConfig) { c.Enabled = cf.enabled("skip_auth") },
	}
	return SkipAuthMiddleware(append(base, opts...)...)
}

// Idempotency returns core idempotency middleware from the config tree
// (middlewares.idempotency.header / replay_header / exempt_methods).
func (cf *Configured) Idempotency(opts ...vayu.IdempotencyOption) vayu.Middleware {
	cfg := vayu.IdempotencyConfig{
		Header:       cf.s("idempotency.header", "Idempotency-Key"),
		ReplayHeader: cf.s("idempotency.replay_header", ""),
	}
	if v := cf.list("idempotency.exempt_methods"); len(v) > 0 {
		cfg.ExemptMethods = v
	}
	cfg.Enabled = cf.enabled("idempotency")
	return vayu.IdempotencyWithConfig(cfg, opts...)
}

// Sessions returns core sessions middleware from the config tree
// (middlewares.sessions.cookie_name/ttl/idle_ttl/same_site/secure/...).
func (cf *Configured) Sessions(opts ...vayu.SessionOption) vayu.Middleware {
	cfg := vayu.SessionConfig{
		CookieName: cf.s("sessions.cookie_name", "vayu_session"),
		TTL:        cf.d("sessions.ttl", 7*24*time.Hour), IdleTTL: cf.d("sessions.idle_ttl", 0),
		Rolling: cf.b("sessions.rolling", false), Secure: cf.b("sessions.secure", false),
		SameSite: cf.s("sessions.same_site", "Lax"), Domain: cf.s("sessions.domain", ""),
		Path: cf.s("sessions.path", ""), Secret: cf.s("sessions.secret", ""),
	}
	cfg.Enabled = cf.enabled("sessions")
	return cf.app.Sessions(cfg, opts...)
}
