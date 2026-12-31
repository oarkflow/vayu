package mw

import (
	"io"
	"os"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/acceptquery"
	"github.com/oarkflow/vayu/mw/actor"
	"github.com/oarkflow/vayu/mw/adaptiveconcurrency"
	"github.com/oarkflow/vayu/mw/apikey"
	"github.com/oarkflow/vayu/mw/apiversion"
	"github.com/oarkflow/vayu/mw/auditlog"
	"github.com/oarkflow/vayu/mw/authfunc"
	"github.com/oarkflow/vayu/mw/backpressure"
	"github.com/oarkflow/vayu/mw/base"
	"github.com/oarkflow/vayu/mw/basicauth"
	"github.com/oarkflow/vayu/mw/bearer"
	"github.com/oarkflow/vayu/mw/blacklist"
	"github.com/oarkflow/vayu/mw/bodylimit"
	"github.com/oarkflow/vayu/mw/botguard"
	"github.com/oarkflow/vayu/mw/bulkhead"
	"github.com/oarkflow/vayu/mw/cachecontrol"
	"github.com/oarkflow/vayu/mw/chaos"
	"github.com/oarkflow/vayu/mw/circuitbreaker"
	"github.com/oarkflow/vayu/mw/coalesce"
	"github.com/oarkflow/vayu/mw/compress"
	"github.com/oarkflow/vayu/mw/concurrencylimit"
	"github.com/oarkflow/vayu/mw/conditional"
	"github.com/oarkflow/vayu/mw/contentdigest"
	"github.com/oarkflow/vayu/mw/correlationid"
	"github.com/oarkflow/vayu/mw/cors"
	"github.com/oarkflow/vayu/mw/csrf"
	"github.com/oarkflow/vayu/mw/decompress"
	"github.com/oarkflow/vayu/mw/dedup"
	"github.com/oarkflow/vayu/mw/deviceauth"
	"github.com/oarkflow/vayu/mw/earlydata"
	"github.com/oarkflow/vayu/mw/favicon"
	"github.com/oarkflow/vayu/mw/fetchmetadata"
	"github.com/oarkflow/vayu/mw/harden"
	"github.com/oarkflow/vayu/mw/helmet"
	"github.com/oarkflow/vayu/mw/hostguard"
	"github.com/oarkflow/vayu/mw/httpsignature"
	"github.com/oarkflow/vayu/mw/i18n"
	"github.com/oarkflow/vayu/mw/ipfilter"
	"github.com/oarkflow/vayu/mw/ipreputation"
	"github.com/oarkflow/vayu/mw/jwtauth"
	"github.com/oarkflow/vayu/mw/loadshed"
	"github.com/oarkflow/vayu/mw/lockout"
	"github.com/oarkflow/vayu/mw/logger"
	"github.com/oarkflow/vayu/mw/maintenance"
	"github.com/oarkflow/vayu/mw/metering"
	"github.com/oarkflow/vayu/mw/methodoverride"
	"github.com/oarkflow/vayu/mw/oidc"
	"github.com/oarkflow/vayu/mw/policy"
	"github.com/oarkflow/vayu/mw/pprof"
	"github.com/oarkflow/vayu/mw/privacy"
	"github.com/oarkflow/vayu/mw/proxy"
	"github.com/oarkflow/vayu/mw/ratelimit"
	"github.com/oarkflow/vayu/mw/rbac"
	"github.com/oarkflow/vayu/mw/realip"
	mwrecover "github.com/oarkflow/vayu/mw/recover"
	"github.com/oarkflow/vayu/mw/redirect"
	"github.com/oarkflow/vayu/mw/replayguard"
	"github.com/oarkflow/vayu/mw/requesthash"
	"github.com/oarkflow/vayu/mw/requestid"
	"github.com/oarkflow/vayu/mw/responsecache"
	"github.com/oarkflow/vayu/mw/responsetime"
	"github.com/oarkflow/vayu/mw/retrybudget"
	"github.com/oarkflow/vayu/mw/rewrite"
	"github.com/oarkflow/vayu/mw/secured"
	"github.com/oarkflow/vayu/mw/securitytxt"
	"github.com/oarkflow/vayu/mw/securityutil"
	"github.com/oarkflow/vayu/mw/servertiming"
	"github.com/oarkflow/vayu/mw/slidingwindow"
	"github.com/oarkflow/vayu/mw/slowlog"
	"github.com/oarkflow/vayu/mw/slowloris"
	"github.com/oarkflow/vayu/mw/staticprecompressed"
	"github.com/oarkflow/vayu/mw/tenant"
	"github.com/oarkflow/vayu/mw/tenantlimit"
	"github.com/oarkflow/vayu/mw/timeout"
	"github.com/oarkflow/vayu/mw/totp"
	"github.com/oarkflow/vayu/mw/webhook"
)

type BaseConfig = base.Config

// ---- Logger ----
type LoggerConfig = logger.Config
type LoggerOption = logger.Option

func Logger(opts ...LoggerOption) vayu.Middleware      { return logger.New(opts...) }
func LoggerWriter(v io.Writer) LoggerOption            { return logger.Writer(v) }
func LoggerFormat(v string) LoggerOption               { return logger.Format(v) }
func LoggerSkipPaths(v []string) LoggerOption          { return logger.SkipPaths(v) }
func LoggerSkip(fn func(c vayu.Ctx) bool) LoggerOption { return logger.Skip(fn) }
func LoggerErrorHandler(fn func(c vayu.Ctx, err error) error) LoggerOption {
	return logger.ErrorHandler(fn)
}
func LoggerEnabled(v bool) LoggerOption      { return logger.Enabled(v) }
func LoggerTimeFormat(v string) LoggerOption { return logger.TimeFormat(v) }

// ---- Recover ----
type RecoverConfig = mwrecover.Config
type RecoverOption = mwrecover.Option

func Recover(opts ...RecoverOption) vayu.Middleware      { return mwrecover.New(opts...) }
func RecoverStackTrace(v bool) RecoverOption             { return mwrecover.StackTrace(v) }
func RecoverLogFn(v func(v any)) RecoverOption           { return mwrecover.LogFn(v) }
func RecoverMessage(v string) RecoverOption              { return mwrecover.Message(v) }
func RecoverSkip(fn func(c vayu.Ctx) bool) RecoverOption { return mwrecover.Skip(fn) }
func RecoverErrorHandler(fn func(c vayu.Ctx, err error) error) RecoverOption {
	return mwrecover.ErrorHandler(fn)
}
func RecoverEnabled(v bool) RecoverOption { return mwrecover.Enabled(v) }
func RecoverStatus(v int) RecoverOption   { return mwrecover.Status(v) }

// ---- CORS ----
type CORSConfig = cors.Config
type CORSOption = cors.Option

func CORS(origins ...string) vayu.Middleware { return cors.New(origins...) }
func CORSWithConfig(cfg CORSConfig, opts ...CORSOption) vayu.Middleware {
	return cors.NewWithConfig(cfg, opts...)
}
func CORSOrigins(v []string) CORSOption            { return cors.Origins(v) }
func CORSMethods(v string) CORSOption              { return cors.Methods(v) }
func CORSHeaders(v string) CORSOption              { return cors.Headers(v) }
func CORSExposedHeaders(v string) CORSOption       { return cors.ExposedHeaders(v) }
func CORSCredentials(v bool) CORSOption            { return cors.Credentials(v) }
func CORSMaxAge(v int) CORSOption                  { return cors.MaxAge(v) }
func CORSSkip(fn func(c vayu.Ctx) bool) CORSOption { return cors.Skip(fn) }
func CORSErrorHandler(fn func(c vayu.Ctx, err error) error) CORSOption {
	return cors.ErrorHandler(fn)
}
func CORSEnabled(v bool) CORSOption        { return cors.Enabled(v) }
func CORSPreflightStatus(v int) CORSOption { return cors.PreflightStatus(v) }
func CORSAllowOriginFunc(v func(string) bool) CORSOption {
	return cors.AllowOriginFunc(v)
}
func CORSAllowPrivateNetwork(v bool) CORSOption { return cors.AllowPrivateNetwork(v) }

// ---- RequestID ----
type RequestIDConfig = requestid.Config
type RequestIDOption = requestid.Option

func RequestID(opts ...RequestIDOption) vayu.Middleware      { return requestid.New(opts...) }
func RequestIDHeader(v string) RequestIDOption               { return requestid.Header(v) }
func RequestIDGenerator(v func() string) RequestIDOption     { return requestid.Generator(v) }
func RequestIDTrustIncoming(v *bool) RequestIDOption         { return requestid.TrustIncoming(v) }
func RequestIDLocalsKey(v string) RequestIDOption            { return requestid.LocalsKey(v) }
func RequestIDSkip(fn func(c vayu.Ctx) bool) RequestIDOption { return requestid.Skip(fn) }
func RequestIDErrorHandler(fn func(c vayu.Ctx, err error) error) RequestIDOption {
	return requestid.ErrorHandler(fn)
}
func RequestIDEnabled(v bool) RequestIDOption  { return requestid.Enabled(v) }
func RequestIDMaxLength(v int) RequestIDOption { return requestid.MaxLength(v) }
func RequestIDValidator(v func(string) bool) RequestIDOption {
	return requestid.Validator(v)
}
func RequestIDTrustIncomingBool(v bool) RequestIDOption {
	return requestid.TrustIncomingBool(v)
}

// ---- SecureHeaders (aliased to securityheaders) ----
type SecureHeadersConfig = secured.Config
type SecureHeadersOption = secured.Option

func SecureHeaders(opts ...SecureHeadersOption) vayu.Middleware {
	return secured.Basic(opts...)
}
func SecureHeadersFrameOptions(v string) SecureHeadersOption {
	return secured.FrameOptions(v)
}
func SecureHeadersReferrerPolicy(v string) SecureHeadersOption {
	return secured.ReferrerPolicy(v)
}
func SecureHeadersHSTS(v string) SecureHeadersOption { return secured.HSTSValue(v) }
func SecureHeadersCSP(v string) SecureHeadersOption  { return secured.CSP(v) }
func SecureHeadersSkip(fn func(c vayu.Ctx) bool) SecureHeadersOption {
	return secured.Skip(fn)
}
func SecureHeadersErrorHandler(fn func(c vayu.Ctx, err error) error) SecureHeadersOption {
	return secured.ErrorHandler(fn)
}
func SecureHeadersEnabled(v bool) SecureHeadersOption { return secured.Enabled(v) }
func SecureHeadersContentTypeOptions(v string) SecureHeadersOption {
	return secured.ContentTypeOptions(v)
}

// ---- SecurityHeaders ----
type SecurityHeadersConfig = secured.Config
type SecurityHeadersOption = secured.Option

func SecurityHeaders(cfg SecurityHeadersConfig, opts ...SecurityHeadersOption) vayu.Middleware {
	return secured.New(cfg, opts...)
}
func SecurityHeadersCSP(v string) SecurityHeadersOption { return secured.CSP(v) }
func SecurityHeadersHSTSMaxAge(v int) SecurityHeadersOption {
	return secured.HSTSMaxAge(v)
}
func SecurityHeadersHSTSValue(v string) SecurityHeadersOption {
	return secured.HSTSValue(v)
}
func SecurityHeadersFrameOptions(v string) SecurityHeadersOption {
	return secured.FrameOptions(v)
}
func SecurityHeadersReferrerPolicy(v string) SecurityHeadersOption {
	return secured.ReferrerPolicy(v)
}
func SecurityHeadersPermissionsPolicy(v string) SecurityHeadersOption {
	return secured.PermissionsPolicy(v)
}
func SecurityHeadersCrossOriginOpener(v string) SecurityHeadersOption {
	return secured.CrossOriginOpener(v)
}
func SecurityHeadersCrossOriginEmbedder(v string) SecurityHeadersOption {
	return secured.CrossOriginEmbedder(v)
}
func SecurityHeadersCrossOriginResource(v string) SecurityHeadersOption {
	return secured.CrossOriginResource(v)
}
func SecurityHeadersContentTypeOptions(v string) SecurityHeadersOption {
	return secured.ContentTypeOptions(v)
}
func SecurityHeadersXSSProtection(v string) SecurityHeadersOption {
	return secured.XSSProtection(v)
}
func SecurityHeadersSkip(fn func(c vayu.Ctx) bool) SecurityHeadersOption {
	return secured.Skip(fn)
}
func SecurityHeadersErrorHandler(fn func(c vayu.Ctx, err error) error) SecurityHeadersOption {
	return secured.ErrorHandler(fn)
}
func SecurityHeadersEnabled(v bool) SecurityHeadersOption { return secured.Enabled(v) }

// ---- Compress ----
type CompressConfig = compress.Config
type CompressOption = compress.Option

func Compress(opts ...CompressOption) vayu.Middleware      { return compress.New(opts...) }
func CompressMinBytes(v int) CompressOption                { return compress.MinBytes(v) }
func CompressLevel(v int) CompressOption                   { return compress.Level(v) }
func CompressTypes(v []string) CompressOption              { return compress.Types(v) }
func CompressSkip(fn func(c vayu.Ctx) bool) CompressOption { return compress.Skip(fn) }
func CompressErrorHandler(fn func(c vayu.Ctx, err error) error) CompressOption {
	return compress.ErrorHandler(fn)
}
func CompressEnabled(v bool) CompressOption { return compress.Enabled(v) }
func CompressAcceptEncodingHeader(v string) CompressOption {
	return compress.AcceptEncodingHeader(v)
}
func CompressEncoding(v string) CompressOption { return compress.Encoding(v) }

// ---- RateLimit & PerIPRateLimit ----
type RateLimitConfig = ratelimit.Config
type RateLimitOption = ratelimit.Option
type PerIPRateLimitConfig = ratelimit.PerIPConfig
type PerIPRateLimitOption = ratelimit.PerIPOption

func RateLimit(limit int, window time.Duration, opts ...RateLimitOption) vayu.Middleware {
	return ratelimit.New(limit, window, opts...)
}
func RateLimitLimit(v int) RateLimitOption            { return ratelimit.Limit(v) }
func RateLimitWindow(v time.Duration) RateLimitOption { return ratelimit.Window(v) }
func RateLimitKeyFn(v func(c vayu.Ctx) string) RateLimitOption {
	return ratelimit.KeyFn(v)
}
func RateLimitMessage(v string) RateLimitOption              { return ratelimit.Message(v) }
func RateLimitSkip(fn func(c vayu.Ctx) bool) RateLimitOption { return ratelimit.Skip(fn) }
func RateLimitErrorHandler(fn func(c vayu.Ctx, err error) error) RateLimitOption {
	return ratelimit.ErrorHandler(fn)
}
func RateLimitEnabled(v bool) RateLimitOption              { return ratelimit.Enabled(v) }
func RateLimitStatus(v int) RateLimitOption                { return ratelimit.Status(v) }
func RateLimitRetryAfterHeader(v string) RateLimitOption   { return ratelimit.RetryAfterHeader(v) }
func RateLimitWithStore(v ratelimit.Store) RateLimitOption { return ratelimit.WithStore(v) }
func RateLimitHeaders(v bool) RateLimitOption              { return ratelimit.Headers(v) }

type RateLimitStore = ratelimit.Store
type RateLimitMemoryStore = ratelimit.MemoryStore

func NewRateLimitMemoryStore() *ratelimit.MemoryStore { return ratelimit.NewMemoryStore() }

func PerIPRateLimit(limit int, window time.Duration, opts ...PerIPRateLimitOption) vayu.Middleware {
	return ratelimit.PerIP(limit, window, opts...)
}
func PerIPRateLimitLimit(v int) PerIPRateLimitOption { return ratelimit.PerIPLimit(v) }
func PerIPRateLimitWindow(v time.Duration) PerIPRateLimitOption {
	return ratelimit.PerIPWindow(v)
}
func PerIPRateLimitMessage(v string) PerIPRateLimitOption { return ratelimit.PerIPMessage(v) }
func PerIPRateLimitSkip(fn func(c vayu.Ctx) bool) PerIPRateLimitOption {
	return ratelimit.PerIPSkip(fn)
}
func PerIPRateLimitErrorHandler(fn func(c vayu.Ctx, err error) error) PerIPRateLimitOption {
	return ratelimit.PerIPErrorHandler(fn)
}
func PerIPRateLimitEnabled(v bool) PerIPRateLimitOption { return ratelimit.PerIPEnabled(v) }
func PerIPRateLimitStatus(v int) PerIPRateLimitOption   { return ratelimit.PerIPStatus(v) }
func PerIPRateLimitRetryAfter(v string) PerIPRateLimitOption {
	return ratelimit.PerIPRetryAfter(v)
}
func PerIPRateLimitRetryAfterHeader(v string) PerIPRateLimitOption {
	return ratelimit.PerIPRetryAfterHeader(v)
}
func PerIPRateLimitKeyFn(v func(c vayu.Ctx) string) PerIPRateLimitOption {
	return ratelimit.PerIPKeyFn(v)
}

// ---- AuthBearer ----
type AuthBearerConfig = bearer.Config
type AuthBearerOption = bearer.Option

func AuthBearer(tokens ...string) vayu.Middleware { return bearer.New(tokens...) }
func AuthBearerWithConfig(cfg AuthBearerConfig, opts ...AuthBearerOption) vayu.Middleware {
	return bearer.NewWithConfig(cfg, opts...)
}
func AuthBearerTokens(v []string) AuthBearerOption             { return bearer.Tokens(v) }
func AuthBearerHeader(v string) AuthBearerOption               { return bearer.Header(v) }
func AuthBearerScheme(v string) AuthBearerOption               { return bearer.Scheme(v) }
func AuthBearerMessage(v string) AuthBearerOption              { return bearer.Message(v) }
func AuthBearerStatus(v int) AuthBearerOption                  { return bearer.Status(v) }
func AuthBearerChallenge(v string) AuthBearerOption            { return bearer.Challenge(v) }
func AuthBearerLocalsKey(v string) AuthBearerOption            { return bearer.LocalsKey(v) }
func AuthBearerSkip(fn func(c vayu.Ctx) bool) AuthBearerOption { return bearer.Skip(fn) }
func AuthBearerErrorHandler(fn func(c vayu.Ctx, err error) error) AuthBearerOption {
	return bearer.ErrorHandler(fn)
}
func AuthBearerEnabled(v bool) AuthBearerOption { return bearer.Enabled(v) }

// ---- AuthAPIKey & APIKeyAuth ----
type AuthAPIKeyConfig = apikey.AuthConfig
type AuthAPIKeyOption = apikey.AuthOption
type APIKeyStore = apikey.APIKeyStore
type APIKeyAuthConfig = apikey.Config
type APIKeyAuthOption = apikey.Option

func AuthAPIKey(keys ...string) vayu.Middleware { return apikey.AuthAPIKey(keys...) }
func AuthAPIKeyWithConfig(cfg AuthAPIKeyConfig, opts ...AuthAPIKeyOption) vayu.Middleware {
	return apikey.AuthAPIKeyWithConfig(cfg, opts...)
}
func AuthAPIKeyKeys(v []string) AuthAPIKeyOption               { return apikey.Keys(v) }
func AuthAPIKeyHeader(v string) AuthAPIKeyOption               { return apikey.AuthHeader(v) }
func AuthAPIKeyMessage(v string) AuthAPIKeyOption              { return apikey.AuthMessage(v) }
func AuthAPIKeyStatus(v int) AuthAPIKeyOption                  { return apikey.AuthStatus(v) }
func AuthAPIKeyChallenge(v string) AuthAPIKeyOption            { return apikey.AuthChallenge(v) }
func AuthAPIKeyLocalsKey(v string) AuthAPIKeyOption            { return apikey.AuthLocalsKey(v) }
func AuthAPIKeySkip(fn func(c vayu.Ctx) bool) AuthAPIKeyOption { return apikey.AuthSkip(fn) }
func AuthAPIKeyErrorHandler(fn func(c vayu.Ctx, err error) error) AuthAPIKeyOption {
	return apikey.AuthErrorHandler(fn)
}
func AuthAPIKeyEnabled(v bool) AuthAPIKeyOption { return apikey.AuthEnabled(v) }

func NewAPIKeyStore() *APIKeyStore { return apikey.NewAPIKeyStore() }
func APIKeyAuth(store *APIKeyStore, opts ...APIKeyAuthOption) vayu.Middleware {
	return apikey.New(store, opts...)
}
func APIKeyAuthHeader(v string) APIKeyAuthOption               { return apikey.Header(v) }
func APIKeyAuthMessage(v string) APIKeyAuthOption              { return apikey.Message(v) }
func APIKeyAuthSkip(fn func(c vayu.Ctx) bool) APIKeyAuthOption { return apikey.Skip(fn) }
func APIKeyAuthErrorHandler(fn func(c vayu.Ctx, err error) error) APIKeyAuthOption {
	return apikey.ErrorHandler(fn)
}
func APIKeyAuthEnabled(v bool) APIKeyAuthOption          { return apikey.Enabled(v) }
func APIKeyAuthLocalsKey(v string) APIKeyAuthOption      { return apikey.LocalsKey(v) }
func APIKeyAuthStatus(v int) APIKeyAuthOption            { return apikey.Status(v) }
func APIKeyAuthFallbackHeader(v string) APIKeyAuthOption { return apikey.FallbackHeader(v) }
func APIKeyAuthFallbackScheme(v string) APIKeyAuthOption { return apikey.FallbackScheme(v) }

// ---- AuthFunc ----
type AuthFuncConfig = authfunc.Config
type AuthFuncOption = authfunc.Option

func AuthFunc(validate func(c vayu.Ctx) bool) vayu.Middleware { return authfunc.New(validate) }
func AuthFuncWithConfig(cfg AuthFuncConfig, opts ...AuthFuncOption) vayu.Middleware {
	return authfunc.NewWithConfig(cfg, opts...)
}
func AuthFuncValidate(v func(c vayu.Ctx) bool) AuthFuncOption { return authfunc.Validate(v) }
func AuthFuncMessage(v string) AuthFuncOption                 { return authfunc.Message(v) }
func AuthFuncStatus(v int) AuthFuncOption                     { return authfunc.Status(v) }
func AuthFuncChallenge(v string) AuthFuncOption               { return authfunc.Challenge(v) }
func AuthFuncSkip(fn func(c vayu.Ctx) bool) AuthFuncOption    { return authfunc.Skip(fn) }
func AuthFuncErrorHandler(fn func(c vayu.Ctx, err error) error) AuthFuncOption {
	return authfunc.ErrorHandler(fn)
}
func AuthFuncEnabled(v bool) AuthFuncOption { return authfunc.Enabled(v) }

// ---- Timeout ----
type TimeoutConfig = timeout.Config
type TimeoutOption = timeout.Option

func Timeout(d time.Duration, opts ...TimeoutOption) vayu.Middleware {
	return timeout.New(d, opts...)
}
func TimeoutDuration(v time.Duration) TimeoutOption      { return timeout.Duration(v) }
func TimeoutMessage(v string) TimeoutOption              { return timeout.Message(v) }
func TimeoutSkip(fn func(c vayu.Ctx) bool) TimeoutOption { return timeout.Skip(fn) }
func TimeoutErrorHandler(fn func(c vayu.Ctx, err error) error) TimeoutOption {
	return timeout.ErrorHandler(fn)
}
func TimeoutEnabled(v bool) TimeoutOption { return timeout.Enabled(v) }
func TimeoutStatus(v int) TimeoutOption   { return timeout.Status(v) }

// ---- CacheControl & NoCache ----
type CacheControlConfig = cachecontrol.Config
type CacheControlOption = cachecontrol.Option
type NoCacheConfig = cachecontrol.NoCacheConfig
type NoCacheOption = cachecontrol.NoCacheOption

func CacheControl(v string, opts ...CacheControlOption) vayu.Middleware {
	return cachecontrol.New(v, opts...)
}
func CacheControlValue(v string) CacheControlOption                { return cachecontrol.Value(v) }
func CacheControlSkip(fn func(c vayu.Ctx) bool) CacheControlOption { return cachecontrol.Skip(fn) }
func CacheControlErrorHandler(fn func(c vayu.Ctx, err error) error) CacheControlOption {
	return cachecontrol.ErrorHandler(fn)
}
func CacheControlEnabled(v bool) CacheControlOption  { return cachecontrol.Enabled(v) }
func CacheControlHeader(v string) CacheControlOption { return cachecontrol.Header(v) }

func NoCache(opts ...NoCacheOption) vayu.Middleware      { return cachecontrol.NoCache(opts...) }
func NoCacheValue(v string) NoCacheOption                { return cachecontrol.NoCacheValue(v) }
func NoCacheSkip(fn func(c vayu.Ctx) bool) NoCacheOption { return cachecontrol.NoCacheSkip(fn) }
func NoCacheErrorHandler(fn func(c vayu.Ctx, err error) error) NoCacheOption {
	return cachecontrol.NoCacheErrorHandler(fn)
}
func NoCacheEnabled(v bool) NoCacheOption  { return cachecontrol.NoCacheEnabled(v) }
func NoCacheHeader(v string) NoCacheOption { return cachecontrol.NoCacheHeader(v) }

// ---- BasicAuth ----
type BasicAuthConfig = basicauth.Config
type BasicAuthOption = basicauth.Option

func BasicAuth(users map[string]string, opts ...BasicAuthOption) vayu.Middleware {
	return basicauth.New(users, opts...)
}
func BasicAuthRealm(v string) BasicAuthOption                { return basicauth.Realm(v) }
func BasicAuthUsers(v map[string]string) BasicAuthOption     { return basicauth.Users(v) }
func BasicAuthLocalsKey(v string) BasicAuthOption            { return basicauth.LocalsKey(v) }
func BasicAuthSkip(fn func(c vayu.Ctx) bool) BasicAuthOption { return basicauth.Skip(fn) }
func BasicAuthErrorHandler(fn func(c vayu.Ctx, err error) error) BasicAuthOption {
	return basicauth.ErrorHandler(fn)
}
func BasicAuthEnabled(v bool) BasicAuthOption   { return basicauth.Enabled(v) }
func BasicAuthHeader(v string) BasicAuthOption  { return basicauth.Header(v) }
func BasicAuthMessage(v string) BasicAuthOption { return basicauth.Message(v) }
func BasicAuthStatus(v int) BasicAuthOption     { return basicauth.Status(v) }
func BasicAuthHashedUsers(v map[string]string) BasicAuthOption {
	return basicauth.HashedUsers(v)
}
func BasicAuthVerify(v func(user, password string) bool) BasicAuthOption {
	return basicauth.Verify(v)
}

// ---- JWTAuth ----
type JWTAuthConfig = jwtauth.Config
type JWTAuthOption = jwtauth.Option

func JWTSign(secret string, claims vayu.Map, ttl time.Duration) (string, error) {
	return jwtauth.JWTSign(secret, claims, ttl)
}
func JWTVerify(secret, token string) (vayu.Map, error) { return jwtauth.JWTVerify(secret, token) }
func JWTAuth(secret string, opts ...JWTAuthOption) vayu.Middleware {
	return jwtauth.New(secret, opts...)
}
func JWTAuthSecret(v string) JWTAuthOption               { return jwtauth.Secret(v) }
func JWTAuthHeader(v string) JWTAuthOption               { return jwtauth.Header(v) }
func JWTAuthScheme(v string) JWTAuthOption               { return jwtauth.Scheme(v) }
func JWTAuthLocalsKey(v string) JWTAuthOption            { return jwtauth.LocalsKey(v) }
func JWTAuthSkip(fn func(c vayu.Ctx) bool) JWTAuthOption { return jwtauth.Skip(fn) }
func JWTAuthErrorHandler(fn func(c vayu.Ctx, err error) error) JWTAuthOption {
	return jwtauth.ErrorHandler(fn)
}
func JWTAuthEnabled(v bool) JWTAuthOption   { return jwtauth.Enabled(v) }
func JWTAuthMessage(v string) JWTAuthOption { return jwtauth.Message(v) }
func JWTAuthStatus(v int) JWTAuthOption     { return jwtauth.Status(v) }

// ---- ResponseCache ----
type ResponseCacheConfig = responsecache.Config
type ResponseCacheOption = responsecache.Option

func ResponseCache(ttl time.Duration, opts ...ResponseCacheOption) vayu.Middleware {
	return responsecache.New(ttl, opts...)
}
func ResponseCacheTTL(v time.Duration) ResponseCacheOption { return responsecache.TTL(v) }
func ResponseCacheKeyFn(v func(c vayu.Ctx) string) ResponseCacheOption {
	return responsecache.KeyFn(v)
}
func ResponseCacheMethods(v []string) ResponseCacheOption { return responsecache.Methods(v) }
func ResponseCacheHeaderName(v string) ResponseCacheOption {
	return responsecache.HeaderName(v)
}
func ResponseCacheSkip(fn func(c vayu.Ctx) bool) ResponseCacheOption {
	return responsecache.Skip(fn)
}
func ResponseCacheErrorHandler(fn func(c vayu.Ctx, err error) error) ResponseCacheOption {
	return responsecache.ErrorHandler(fn)
}
func ResponseCacheEnabled(v bool) ResponseCacheOption     { return responsecache.Enabled(v) }
func ResponseCacheHitValue(v string) ResponseCacheOption  { return responsecache.HitValue(v) }
func ResponseCacheMissValue(v string) ResponseCacheOption { return responsecache.MissValue(v) }

// ---- Helmet ----
type HelmetConfig = helmet.Config
type HelmetOption = helmet.Option

func Helmet(opts ...HelmetOption) vayu.Middleware      { return helmet.New(opts...) }
func HelmetCSP(v string) HelmetOption                  { return helmet.CSP(v) }
func HelmetFrameOptions(v string) HelmetOption         { return helmet.FrameOptions(v) }
func HelmetHSTS(v string) HelmetOption                 { return helmet.HSTS(v) }
func HelmetSkip(fn func(c vayu.Ctx) bool) HelmetOption { return helmet.Skip(fn) }
func HelmetErrorHandler(fn func(c vayu.Ctx, err error) error) HelmetOption {
	return helmet.ErrorHandler(fn)
}
func HelmetEnabled(v bool) HelmetOption              { return helmet.Enabled(v) }
func HelmetContentTypeOptions(v string) HelmetOption { return helmet.ContentTypeOptions(v) }
func HelmetReferrerPolicy(v string) HelmetOption     { return helmet.ReferrerPolicy(v) }
func HelmetXSSProtection(v string) HelmetOption      { return helmet.XSSProtection(v) }
func HelmetCrossOriginOpener(v string) HelmetOption  { return helmet.CrossOriginOpener(v) }
func HelmetCrossOriginResource(v string) HelmetOption {
	return helmet.CrossOriginResource(v)
}
func HelmetCrossOriginEmbedder(v string) HelmetOption {
	return helmet.CrossOriginEmbedder(v)
}
func HelmetPermissionsPolicy(v string) HelmetOption { return helmet.PermissionsPolicy(v) }

// ---- IPAllow / IPDeny ----
type IPAllowConfig = ipfilter.AllowConfig
type IPAllowOption = ipfilter.AllowOption
type IPDenyConfig = ipfilter.DenyConfig
type IPDenyOption = ipfilter.DenyOption

func IPAllow(ips ...string) vayu.Middleware { return ipfilter.IPAllow(ips...) }
func IPAllowWithConfig(cfg IPAllowConfig, opts ...IPAllowOption) vayu.Middleware {
	return ipfilter.IPAllowWithConfig(cfg, opts...)
}
func IPAllowIPs(v []string) IPAllowOption                { return ipfilter.AllowIPs(v) }
func IPAllowMessage(v string) IPAllowOption              { return ipfilter.AllowMessage(v) }
func IPAllowSkip(fn func(c vayu.Ctx) bool) IPAllowOption { return ipfilter.AllowSkip(fn) }
func IPAllowErrorHandler(fn func(c vayu.Ctx, err error) error) IPAllowOption {
	return ipfilter.AllowErrorHandler(fn)
}
func IPAllowEnabled(v bool) IPAllowOption { return ipfilter.AllowEnabled(v) }
func IPAllowStatus(v int) IPAllowOption   { return ipfilter.AllowStatus(v) }

func IPDeny(ips ...string) vayu.Middleware { return ipfilter.IPDeny(ips...) }
func IPDenyWithConfig(cfg IPDenyConfig, opts ...IPDenyOption) vayu.Middleware {
	return ipfilter.IPDenyWithConfig(cfg, opts...)
}
func IPDenyIPs(v []string) IPDenyOption                { return ipfilter.DenyIPs(v) }
func IPDenyMessage(v string) IPDenyOption              { return ipfilter.DenyMessage(v) }
func IPDenySkip(fn func(c vayu.Ctx) bool) IPDenyOption { return ipfilter.DenySkip(fn) }
func IPDenyErrorHandler(fn func(c vayu.Ctx, err error) error) IPDenyOption {
	return ipfilter.DenyErrorHandler(fn)
}
func IPDenyEnabled(v bool) IPDenyOption { return ipfilter.DenyEnabled(v) }
func IPDenyStatus(v int) IPDenyOption   { return ipfilter.DenyStatus(v) }

// ---- Maintenance ----
type MaintenanceConfig = maintenance.Config
type MaintenanceOption = maintenance.Option

func Maintenance(retryAfter string, allowPaths ...string) vayu.Middleware {
	return maintenance.New(retryAfter, allowPaths...)
}
func MaintenanceWithConfig(cfg MaintenanceConfig, opts ...MaintenanceOption) vayu.Middleware {
	return maintenance.NewWithConfig(cfg, opts...)
}
func MaintenanceRetryAfter(v string) MaintenanceOption   { return maintenance.RetryAfter(v) }
func MaintenanceAllowPaths(v []string) MaintenanceOption { return maintenance.AllowPaths(v) }
func MaintenanceMessage(v string) MaintenanceOption      { return maintenance.Message(v) }
func MaintenanceStatus(v int) MaintenanceOption          { return maintenance.Status(v) }
func MaintenanceSkip(fn func(c vayu.Ctx) bool) MaintenanceOption {
	return maintenance.Skip(fn)
}
func MaintenanceErrorHandler(fn func(c vayu.Ctx, err error) error) MaintenanceOption {
	return maintenance.ErrorHandler(fn)
}
func MaintenanceEnabled(v bool) MaintenanceOption { return maintenance.Enabled(v) }
func MaintenanceRetryAfterHeader(v string) MaintenanceOption {
	return maintenance.RetryAfterHeader(v)
}

// ---- APIVersion & VersionMiddleware ----
type APIVersionConfig = apiversion.Config
type APIVersionOption = apiversion.Option
type VersionInfo = apiversion.VersionInfo
type VersionConfig = apiversion.VersionConfig
type VersionOption = apiversion.VersionOption

func APIVersion(opts ...APIVersionOption) vayu.Middleware      { return apiversion.New(opts...) }
func APIVersionHeader(v string) APIVersionOption               { return apiversion.Header(v) }
func APIVersionDefault(v string) APIVersionOption              { return apiversion.Default(v) }
func APIVersionLocalsKey(v string) APIVersionOption            { return apiversion.LocalsKey(v) }
func APIVersionSkip(fn func(c vayu.Ctx) bool) APIVersionOption { return apiversion.Skip(fn) }
func APIVersionErrorHandler(fn func(c vayu.Ctx, err error) error) APIVersionOption {
	return apiversion.ErrorHandler(fn)
}
func APIVersionEnabled(v bool) APIVersionOption        { return apiversion.Enabled(v) }
func APIVersionAcceptHeader(v string) APIVersionOption { return apiversion.AcceptHeader(v) }

func RegisterVersion(info VersionInfo) { apiversion.RegisterVersion(info) }
func Deprecate(version string, sunset time.Time, successor string) {
	apiversion.Deprecate(version, sunset, successor)
}
func VersionMiddleware(opts ...VersionOption) vayu.Middleware {
	return apiversion.VersionMiddleware(opts...)
}
func VersionGroup(a *vayu.App, version string) *vayu.Group {
	return apiversion.VersionGroup(a, version)
}
func VersionHeader(v string) VersionOption               { return apiversion.VersionHeader(v) }
func VersionSkip(fn func(c vayu.Ctx) bool) VersionOption { return apiversion.VersionSkip(fn) }
func VersionErrorHandler(fn func(c vayu.Ctx, err error) error) VersionOption {
	return apiversion.VersionErrorHandler(fn)
}
func VersionEnabled(v bool) VersionOption             { return apiversion.VersionEnabled(v) }
func VersionLocalsKey(v string) VersionOption         { return apiversion.VersionLocalsKey(v) }
func VersionDeprecationHeader(v string) VersionOption { return apiversion.VersionDeprecationHeader(v) }
func VersionSunsetHeader(v string) VersionOption      { return apiversion.VersionSunsetHeader(v) }
func VersionLinkHeader(v string) VersionOption        { return apiversion.VersionLinkHeader(v) }
func VersionMessage(v string) VersionOption           { return apiversion.VersionMessage(v) }
func VersionStatus(v int) VersionOption               { return apiversion.VersionStatus(v) }

// ---- I18n ----
type I18n = i18n.I18n
type I18nConfig = i18n.Config
type I18nOption = i18n.Option

func I18nHeader(v string) I18nOption               { return i18n.Header(v) }
func I18nLocalsKey(v string) I18nOption            { return i18n.LocalsKey(v) }
func I18nTranslatorKey(v string) I18nOption        { return i18n.TranslatorKey(v) }
func I18nQueryParam(v string) I18nOption           { return i18n.QueryParam(v) }
func I18nCookieName(v string) I18nOption           { return i18n.CookieName(v) }
func I18nSkip(fn func(c vayu.Ctx) bool) I18nOption { return i18n.Skip(fn) }
func I18nErrorHandler(fn func(c vayu.Ctx, err error) error) I18nOption {
	return i18n.ErrorHandler(fn)
}
func I18nEnabled(v bool) I18nOption { return i18n.Enabled(v) }

// ---- AuditLog ----
type AuditLogConfig = auditlog.Config
type AuditLogOption = auditlog.Option

func AuditLog(fn func(c vayu.Ctx, status int, dur time.Duration), opts ...AuditLogOption) vayu.Middleware {
	return auditlog.New(fn, opts...)
}
func AuditLogFn(v func(c vayu.Ctx, status int, dur time.Duration)) AuditLogOption {
	return auditlog.Fn(v)
}
func AuditLogSkip(fn func(c vayu.Ctx) bool) AuditLogOption { return auditlog.Skip(fn) }
func AuditLogErrorHandler(fn func(c vayu.Ctx, err error) error) AuditLogOption {
	return auditlog.ErrorHandler(fn)
}
func AuditLogEnabled(v bool) AuditLogOption { return auditlog.Enabled(v) }

// ---- ConcurrencyLimit & Bulkhead ----
type ConcurrencyLimitConfig = concurrencylimit.Config
type ConcurrencyLimitOption = concurrencylimit.Option

func ConcurrencyLimit(n int, opts ...ConcurrencyLimitOption) vayu.Middleware {
	return concurrencylimit.New(n, opts...)
}
func ConcurrencyLimitLimit(v int) ConcurrencyLimitOption      { return concurrencylimit.Limit(v) }
func ConcurrencyLimitMessage(v string) ConcurrencyLimitOption { return concurrencylimit.Message(v) }
func ConcurrencyLimitSkip(fn func(c vayu.Ctx) bool) ConcurrencyLimitOption {
	return concurrencylimit.Skip(fn)
}
func ConcurrencyLimitErrorHandler(fn func(c vayu.Ctx, err error) error) ConcurrencyLimitOption {
	return concurrencylimit.ErrorHandler(fn)
}
func ConcurrencyLimitEnabled(v bool) ConcurrencyLimitOption { return concurrencylimit.Enabled(v) }
func ConcurrencyLimitStatus(v int) ConcurrencyLimitOption   { return concurrencylimit.Status(v) }

func Bulkhead(limit int, opts ...ConcurrencyLimitOption) vayu.Middleware {
	return bulkhead.New(limit, opts...)
}

// ---- CSRF ----
type CSRFConfig = csrf.Config
type CSRFOption = csrf.Option

func CSRF(opts ...CSRFOption) vayu.Middleware { return csrf.New(opts...) }
func CSRFWithConfig(cfg CSRFConfig, opts ...CSRFOption) vayu.Middleware {
	return csrf.NewWithConfig(cfg, opts...)
}
func CSRFCookieName(v string) CSRFOption           { return csrf.CookieName(v) }
func CSRFHeaderName(v string) CSRFOption           { return csrf.HeaderName(v) }
func CSRFFormField(v string) CSRFOption            { return csrf.FormField(v) }
func CSRFSameSite(v string) CSRFOption             { return csrf.SameSite(v) }
func CSRFSecure(v bool) CSRFOption                 { return csrf.Secure(v) }
func CSRFPath(v string) CSRFOption                 { return csrf.Path(v) }
func CSRFDomain(v string) CSRFOption               { return csrf.Domain(v) }
func CSRFMaxAge(v int) CSRFOption                  { return csrf.MaxAge(v) }
func CSRFLocalsKey(v string) CSRFOption            { return csrf.LocalsKey(v) }
func CSRFSkip(fn func(c vayu.Ctx) bool) CSRFOption { return csrf.Skip(fn) }
func CSRFErrorHandler(fn func(c vayu.Ctx, err error) error) CSRFOption {
	return csrf.ErrorHandler(fn)
}
func CSRFEnabled(v bool) CSRFOption            { return csrf.Enabled(v) }
func CSRFMessage(v string) CSRFOption          { return csrf.Message(v) }
func CSRFStatus(v int) CSRFOption              { return csrf.Status(v) }
func CSRFSafeMethods(v []string) CSRFOption    { return csrf.SafeMethods(v) }
func CSRFAuthHeaders(v []string) CSRFOption    { return csrf.AuthHeaders(v) }
func CSRFExemptAuthHeaders(v bool) CSRFOption  { return csrf.ExemptAuthHeaders(v) }
func CSRFCheckOrigin(v bool) CSRFOption        { return csrf.CheckOrigin(v) }
func CSRFTrustedOrigins(v []string) CSRFOption { return csrf.TrustedOrigins(v) }

// ---- RBAC (interchangeable via vayu.Authorizer) ----
type RBAC = rbac.RBAC
type RequirePermissionConfig = rbac.Config
type RequirePermissionOption = rbac.Option

func NewRBAC() *RBAC { return rbac.NewRBAC() }
func RequirePermission(authz vayu.Authorizer, perm string, opts ...RequirePermissionOption) vayu.Middleware {
	return rbac.RequirePermission(authz, perm, opts...)
}
func RequirePermissionLocalsKey(v string) RequirePermissionOption { return rbac.LocalsKey(v) }
func RequirePermissionMessage(v string) RequirePermissionOption   { return rbac.Message(v) }
func RequirePermissionStatus(v int) RequirePermissionOption       { return rbac.Status(v) }
func RequirePermissionSkip(fn func(c vayu.Ctx) bool) RequirePermissionOption {
	return rbac.Skip(fn)
}
func RequirePermissionErrorHandler(fn func(c vayu.Ctx, err error) error) RequirePermissionOption {
	return rbac.ErrorHandler(fn)
}
func RequirePermissionEnabled(v bool) RequirePermissionOption { return rbac.Enabled(v) }
func RequirePermissionAuthorizer(a vayu.Authorizer) RequirePermissionOption {
	return rbac.WithAuthorizer(a)
}

// ---- Security primitives & utilities ----
type Lockout = lockout.Lockout
type TokenBlacklist = blacklist.TokenBlacklist
type BotGuardConfig = botguard.Config
type BotGuardOption = botguard.Option
type PasswordPolicy = securityutil.PasswordPolicy

func MountSecurityTxt(a *vayu.App, contact string) *vayu.App {
	return securitytxt.MountSecurityTxt(a, contact)
}
func NewLockout(max int, window, lockFor time.Duration) *Lockout {
	return lockout.New(max, window, lockFor)
}
func TOTPSecret() string                                   { return totp.TOTPSecret() }
func TOTPVerify(secret, code string) bool                  { return totp.TOTPVerify(secret, code) }
func NewTokenBlacklist() *TokenBlacklist                   { return blacklist.New() }
func BotGuard(opts ...BotGuardOption) vayu.Middleware      { return botguard.New(opts...) }
func BotGuardBlocklist(v []string) BotGuardOption          { return botguard.Blocklist(v) }
func BotGuardMessage(v string) BotGuardOption              { return botguard.Message(v) }
func BotGuardSkip(fn func(c vayu.Ctx) bool) BotGuardOption { return botguard.Skip(fn) }
func BotGuardErrorHandler(fn func(c vayu.Ctx, err error) error) BotGuardOption {
	return botguard.ErrorHandler(fn)
}
func BotGuardEnabled(v bool) BotGuardOption  { return botguard.Enabled(v) }
func BotGuardHeader(v string) BotGuardOption { return botguard.Header(v) }
func BotGuardStatus(v int) BotGuardOption    { return botguard.Status(v) }

func SanitizeHTML(s string) string                   { return securityutil.SanitizeHTML(s) }
func SafePath(base, userPath string) (string, error) { return securityutil.SafePath(base, userPath) }
func OpenSafeFile(base, userPath string, flags int, perm os.FileMode) (*os.File, error) {
	return securityutil.OpenSafeFile(base, userPath, flags, perm)
}
func SSRFGuard(rawURL string) error { return securityutil.SSRFGuard(rawURL) }
func UploadGuard(filename string, data []byte, allowedExts []string) error {
	return securityutil.UploadGuard(filename, data, allowedExts)
}
func PKCEPair() (string, string) { return oidc.PKCEPair() }
func OAuth2AuthURL(authEndpoint, clientID, redirectURI, scope, state, challenge string) string {
	return oidc.OAuth2AuthURL(authEndpoint, clientID, redirectURI, scope, state, challenge)
}
func MountOIDCDiscovery(a *vayu.App, issuer string) *vayu.App {
	return oidc.MountOIDCDiscovery(a, issuer)
}

// ---- Harden ----
type HardenConfig = harden.Config
type RequireAuthConfig = harden.RequireAuthConfig
type RequireAuthOption = harden.RequireAuthOption
type SkipAuthConfig = harden.SkipAuthConfig
type SkipAuthOption = harden.SkipAuthOption

func Harden(a *vayu.App, cfg HardenConfig) *vayu.App { return harden.New(a, cfg) }
func IsHardened(a *vayu.App) bool                    { return harden.IsHardened(a) }
func LoginUser(c vayu.Ctx, userID any)               { harden.LoginUser(c, userID) }
func LoginUserWithKey(c vayu.Ctx, userID any, userKey, loginAtKey string) {
	harden.LoginUserWithKey(c, userID, userKey, loginAtKey)
}
func LogoutUser(c vayu.Ctx) { harden.LogoutUser(c) }
func LogoutUserCookies(c vayu.Ctx, cookieNames ...string) {
	harden.LogoutUserCookies(c, cookieNames...)
}
func CurrentUser(c vayu.Ctx) any                    { return harden.CurrentUser(c) }
func CurrentUserWithKey(c vayu.Ctx, key string) any { return harden.CurrentUserWithKey(c, key) }
func RequireAuth(opts ...RequireAuthOption) vayu.Middleware {
	return harden.RequireAuth(opts...)
}
func RequireAuthMessage(v string) RequireAuthOption { return harden.RequireAuthMessage(v) }
func RequireAuthRedirectPath(v string) RequireAuthOption {
	return harden.RequireAuthRedirectPath(v)
}
func RequireAuthSkip(fn func(c vayu.Ctx) bool) RequireAuthOption {
	return harden.RequireAuthSkip(fn)
}
func RequireAuthErrorHandler(fn func(c vayu.Ctx, err error) error) RequireAuthOption {
	return harden.RequireAuthErrorHandler(fn)
}
func RequireAuthEnabled(v bool) RequireAuthOption { return harden.RequireAuthEnabled(v) }
func RequireAuthStatus(v int) RequireAuthOption   { return harden.RequireAuthStatus(v) }
func RequireAuthUserLocalsKey(v string) RequireAuthOption {
	return harden.RequireAuthUserLocalsKey(v)
}
func RequireAuthOwnerLocalsKey(v string) RequireAuthOption {
	return harden.RequireAuthOwnerLocalsKey(v)
}
func Skip(h vayu.Handler) vayu.Handler { return harden.Skip(h) }
func SkipAuthMiddleware(opts ...SkipAuthOption) vayu.Middleware {
	return harden.SkipAuthMiddleware(opts...)
}
func SkipAuthLocalsKey(v string) SkipAuthOption            { return harden.SkipAuthLocalsKey(v) }
func SkipAuthSkip(fn func(c vayu.Ctx) bool) SkipAuthOption { return harden.SkipAuthSkip(fn) }
func SkipAuthErrorHandler(fn func(c vayu.Ctx, err error) error) SkipAuthOption {
	return harden.SkipAuthErrorHandler(fn)
}
func SkipAuthEnabled(v bool) SkipAuthOption { return harden.SkipAuthEnabled(v) }
func SkipRoute(a *vayu.App, method, path string) *vayu.App {
	return harden.SkipRoute(a, method, path)
}

// ---- Resilience & Metering ----
type ChaosConfig = chaos.Config
type ChaosOption = chaos.Option
type CircuitBreaker = circuitbreaker.CircuitBreaker
type CircuitBreakerConfig = circuitbreaker.Config
type CircuitBreakerOption = circuitbreaker.Option
type AdaptiveConcurrencyConfig = adaptiveconcurrency.Config
type AdaptiveConcurrencyOption = adaptiveconcurrency.Option
type CoalesceConfig = coalesce.Config
type CoalesceOption = coalesce.Option
type Meter = metering.Meter
type MeteringConfig = metering.Config
type MeteringOption = metering.Option

func Chaos(latency time.Duration, errorRate float64, opts ...ChaosOption) vayu.Middleware {
	return chaos.New(latency, errorRate, opts...)
}
func ChaosLatency(v time.Duration) ChaosOption       { return chaos.Latency(v) }
func ChaosErrorRate(v float64) ChaosOption           { return chaos.ErrorRate(v) }
func ChaosMessage(v string) ChaosOption              { return chaos.Message(v) }
func ChaosSkip(fn func(c vayu.Ctx) bool) ChaosOption { return chaos.Skip(fn) }
func ChaosErrorHandler(fn func(c vayu.Ctx, err error) error) ChaosOption {
	return chaos.ErrorHandler(fn)
}
func ChaosEnabled(v bool) ChaosOption { return chaos.Enabled(v) }
func ChaosStatus(v int) ChaosOption   { return chaos.Status(v) }

func CircuitBreakerThreshold(v int) CircuitBreakerOption { return circuitbreaker.Threshold(v) }
func CircuitBreakerReset(v time.Duration) CircuitBreakerOption {
	return circuitbreaker.Reset(v)
}
func CircuitBreakerMessage(v string) CircuitBreakerOption { return circuitbreaker.Message(v) }
func CircuitBreakerStatus(v int) CircuitBreakerOption     { return circuitbreaker.Status(v) }
func CircuitBreakerSkip(fn func(c vayu.Ctx) bool) CircuitBreakerOption {
	return circuitbreaker.Skip(fn)
}
func CircuitBreakerErrorHandler(fn func(c vayu.Ctx, err error) error) CircuitBreakerOption {
	return circuitbreaker.ErrorHandler(fn)
}
func CircuitBreakerEnabled(v bool) CircuitBreakerOption { return circuitbreaker.Enabled(v) }

func AdaptiveConcurrency(initial int, opts ...AdaptiveConcurrencyOption) vayu.Middleware {
	return adaptiveconcurrency.New(initial, opts...)
}
func AdaptiveConcurrencyInitial(v int) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.Initial(v)
}
func AdaptiveConcurrencyMessage(v string) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.Message(v)
}
func AdaptiveConcurrencySkip(fn func(c vayu.Ctx) bool) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.Skip(fn)
}
func AdaptiveConcurrencyErrorHandler(fn func(c vayu.Ctx, err error) error) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.ErrorHandler(fn)
}
func AdaptiveConcurrencyEnabled(v bool) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.Enabled(v)
}
func AdaptiveConcurrencyStatus(v int) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.Status(v)
}
func AdaptiveConcurrencyFastThreshold(v time.Duration) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.FastThreshold(v)
}
func AdaptiveConcurrencySlowThreshold(v time.Duration) AdaptiveConcurrencyOption {
	return adaptiveconcurrency.SlowThreshold(v)
}

func Coalesce(opts ...CoalesceOption) vayu.Middleware        { return coalesce.New(opts...) }
func CoalesceKeyFn(v func(c vayu.Ctx) string) CoalesceOption { return coalesce.KeyFn(v) }
func CoalesceMethods(v []string) CoalesceOption              { return coalesce.Methods(v) }
func CoalesceSkip(fn func(c vayu.Ctx) bool) CoalesceOption   { return coalesce.Skip(fn) }
func CoalesceErrorHandler(fn func(c vayu.Ctx, err error) error) CoalesceOption {
	return coalesce.ErrorHandler(fn)
}
func CoalesceEnabled(v bool) CoalesceOption { return coalesce.Enabled(v) }

func NewMeter() *Meter            { return metering.NewMeter() }
func MeterFor(a *vayu.App) *Meter { return metering.MeterFor(a) }
func MeteringMiddleware(a *vayu.App, tenantFn func(c vayu.Ctx) string, opts ...MeteringOption) vayu.Middleware {
	return metering.New(a, tenantFn, opts...)
}
func MeteringRequestsMetric(v string) MeteringOption       { return metering.RequestsMetric(v) }
func MeteringBytesMetric(v string) MeteringOption          { return metering.BytesMetric(v) }
func MeteringSkip(fn func(c vayu.Ctx) bool) MeteringOption { return metering.Skip(fn) }
func MeteringErrorHandler(fn func(c vayu.Ctx, err error) error) MeteringOption {
	return metering.ErrorHandler(fn)
}
func MeteringEnabled(v bool) MeteringOption { return metering.Enabled(v) }

// ---- Rewrite, Redirect, MethodOverride, BodyLimit, ResponseTime, RealIP ----
type RewriteConfig = rewrite.Config
type RewriteOption = rewrite.Option
type HTTPSRedirectConfig = redirect.HTTPSConfig
type HTTPSRedirectOption = redirect.HTTPSOption
type WWWRedirectConfig = redirect.WWWConfig
type WWWRedirectOption = redirect.WWWOption
type TrailingSlashRedirectConfig = redirect.TrailingSlashConfig
type TrailingSlashRedirectOption = redirect.TrailingSlashOption
type MethodOverrideConfig = methodoverride.Config
type MethodOverrideOption = methodoverride.Option
type BodyLimitConfig = bodylimit.Config
type BodyLimitOption = bodylimit.Option
type ResponseTimeConfig = responsetime.Config
type ResponseTimeOption = responsetime.Option
type RealIPConfig = realip.Config
type RealIPOption = realip.Option

func Rewrite(rules map[string]string, opts ...RewriteOption) vayu.Middleware {
	return rewrite.New(rules, opts...)
}
func RewriteRules(v map[string]string) RewriteOption     { return rewrite.Rules(v) }
func RewriteStatus(v int) RewriteOption                  { return rewrite.Status(v) }
func RewriteSkip(fn func(c vayu.Ctx) bool) RewriteOption { return rewrite.Skip(fn) }
func RewriteErrorHandler(fn func(c vayu.Ctx, err error) error) RewriteOption {
	return rewrite.ErrorHandler(fn)
}
func RewriteEnabled(v bool) RewriteOption { return rewrite.Enabled(v) }

func HTTPSRedirect(opts ...HTTPSRedirectOption) vayu.Middleware {
	return redirect.HTTPSRedirect(opts...)
}
func HTTPSRedirectStatus(v int) HTTPSRedirectOption { return redirect.HTTPSStatus(v) }
func HTTPSRedirectSkip(fn func(c vayu.Ctx) bool) HTTPSRedirectOption {
	return redirect.HTTPSSkip(fn)
}
func HTTPSRedirectErrorHandler(fn func(c vayu.Ctx, err error) error) HTTPSRedirectOption {
	return redirect.HTTPSErrorHandler(fn)
}
func HTTPSRedirectEnabled(v bool) HTTPSRedirectOption       { return redirect.HTTPSEnabled(v) }
func HTTPSRedirectProtoHeader(v string) HTTPSRedirectOption { return redirect.HTTPSProtoHeader(v) }
func HTTPSRedirectProtoValue(v string) HTTPSRedirectOption  { return redirect.HTTPSProtoValue(v) }
func HTTPSRedirectScheme(v string) HTTPSRedirectOption      { return redirect.HTTPSScheme(v) }

func WWWRedirect(toWWW bool, opts ...WWWRedirectOption) vayu.Middleware {
	return redirect.WWWRedirect(toWWW, opts...)
}
func WWWRedirectToWWW(v bool) WWWRedirectOption                  { return redirect.WWWToWWW(v) }
func WWWRedirectStatus(v int) WWWRedirectOption                  { return redirect.WWWStatus(v) }
func WWWRedirectSkip(fn func(c vayu.Ctx) bool) WWWRedirectOption { return redirect.WWWSkip(fn) }
func WWWRedirectErrorHandler(fn func(c vayu.Ctx, err error) error) WWWRedirectOption {
	return redirect.WWWErrorHandler(fn)
}
func WWWRedirectEnabled(v bool) WWWRedirectOption  { return redirect.WWWEnabled(v) }
func WWWRedirectScheme(v string) WWWRedirectOption { return redirect.WWWScheme(v) }
func WWWRedirectPrefix(v string) WWWRedirectOption { return redirect.WWWPrefix(v) }

func TrailingSlashRedirect(add bool, opts ...TrailingSlashRedirectOption) vayu.Middleware {
	return redirect.TrailingSlashRedirect(add, opts...)
}
func TrailingSlashAdd(v bool) TrailingSlashRedirectOption { return redirect.TrailingSlashAdd(v) }
func TrailingSlashStatus(v int) TrailingSlashRedirectOption {
	return redirect.TrailingSlashStatus(v)
}
func TrailingSlashRedirectSkip(fn func(c vayu.Ctx) bool) TrailingSlashRedirectOption {
	return redirect.TrailingSlashSkip(fn)
}
func TrailingSlashRedirectErrorHandler(fn func(c vayu.Ctx, err error) error) TrailingSlashRedirectOption {
	return redirect.TrailingSlashErrorHandler(fn)
}
func TrailingSlashRedirectEnabled(v bool) TrailingSlashRedirectOption {
	return redirect.TrailingSlashEnabled(v)
}

func MethodOverride(opts ...MethodOverrideOption) vayu.Middleware {
	return methodoverride.New(opts...)
}
func MethodOverrideHeader(v string) MethodOverrideOption { return methodoverride.Header(v) }
func MethodOverrideFormField(v string) MethodOverrideOption {
	return methodoverride.FormField(v)
}
func MethodOverrideSkip(fn func(c vayu.Ctx) bool) MethodOverrideOption {
	return methodoverride.Skip(fn)
}
func MethodOverrideErrorHandler(fn func(c vayu.Ctx, err error) error) MethodOverrideOption {
	return methodoverride.ErrorHandler(fn)
}
func MethodOverrideEnabled(v bool) MethodOverrideOption { return methodoverride.Enabled(v) }
func MethodOverrideSourceMethods(v []string) MethodOverrideOption {
	return methodoverride.SourceMethods(v)
}

func BodyLimit(max int64, opts ...BodyLimitOption) vayu.Middleware {
	return bodylimit.New(max, opts...)
}
func BodyLimitMax(v int64) BodyLimitOption                   { return bodylimit.Max(v) }
func BodyLimitMessage(v string) BodyLimitOption              { return bodylimit.Message(v) }
func BodyLimitSkip(fn func(c vayu.Ctx) bool) BodyLimitOption { return bodylimit.Skip(fn) }
func BodyLimitErrorHandler(fn func(c vayu.Ctx, err error) error) BodyLimitOption {
	return bodylimit.ErrorHandler(fn)
}
func BodyLimitEnabled(v bool) BodyLimitOption { return bodylimit.Enabled(v) }
func BodyLimitStatus(v int) BodyLimitOption   { return bodylimit.Status(v) }

func ResponseTime(opts ...ResponseTimeOption) vayu.Middleware {
	return responsetime.New(opts...)
}
func ResponseTimeHeader(v string) ResponseTimeOption { return responsetime.Header(v) }
func ResponseTimeSkip(fn func(c vayu.Ctx) bool) ResponseTimeOption {
	return responsetime.Skip(fn)
}
func ResponseTimeErrorHandler(fn func(c vayu.Ctx, err error) error) ResponseTimeOption {
	return responsetime.ErrorHandler(fn)
}
func ResponseTimeEnabled(v bool) ResponseTimeOption  { return responsetime.Enabled(v) }
func ResponseTimeSuffix(v string) ResponseTimeOption { return responsetime.Suffix(v) }

func RealIP(trusted ...string) vayu.Middleware { return realip.New(trusted...) }
func RealIPWithConfig(cfg RealIPConfig, opts ...RealIPOption) vayu.Middleware {
	return realip.NewWithConfig(cfg, opts...)
}
func RealIPTrusted(v []string) RealIPOption            { return realip.Trusted(v) }
func RealIPLocalsKey(v string) RealIPOption            { return realip.LocalsKey(v) }
func RealIPSkip(fn func(c vayu.Ctx) bool) RealIPOption { return realip.Skip(fn) }
func RealIPErrorHandler(fn func(c vayu.Ctx, err error) error) RealIPOption {
	return realip.ErrorHandler(fn)
}
func RealIPEnabled(v bool) RealIPOption { return realip.Enabled(v) }

// ---- StaticPrecompressed ----
type StaticPrecompressedConfig = staticprecompressed.Config
type StaticPrecompressedOption = staticprecompressed.Option

func StaticPrecompressed(a *vayu.App, prefix, dir string, opts ...StaticPrecompressedOption) {
	staticprecompressed.New(a, prefix, dir, opts...)
}
func StaticPrecompressedAcceptEncodingHeader(v string) StaticPrecompressedOption {
	return staticprecompressed.AcceptEncodingHeader(v)
}
func StaticPrecompressedEncodings(v map[string]string) StaticPrecompressedOption {
	return staticprecompressed.Encodings(v)
}
func StaticPrecompressedSkip(fn func(c vayu.Ctx) bool) StaticPrecompressedOption {
	return staticprecompressed.Skip(fn)
}
func StaticPrecompressedEnabled(v bool) StaticPrecompressedOption {
	return staticprecompressed.Enabled(v)
}

// ---- Gateway ----
type DecompressConfig = decompress.Config
type DecompressOption = decompress.Option
type ProxyConfig = proxy.Config
type ProxyOption = proxy.Option
type WebhookVerifyConfig = webhook.Config
type WebhookVerifyOption = webhook.Option
type TenantConfig = tenant.Config
type TenantOption = tenant.Option

func Decompress(opts ...DecompressOption) vayu.Middleware { return decompress.New(opts...) }
func DecompressMaxBytes(n int64) DecompressOption         { return decompress.MaxBytes(n) }
func DecompressEnabled(v bool) DecompressOption           { return decompress.Enabled(v) }

func Proxy(upstreams []string, opts ...ProxyOption) vayu.Middleware {
	return proxy.New(upstreams, opts...)
}
func ProxyStripPrefix(p string) ProxyOption    { return proxy.StripPrefix(p) }
func ProxyTimeout(d time.Duration) ProxyOption { return proxy.Timeout(d) }
func ProxyEnabled(v bool) ProxyOption          { return proxy.Enabled(v) }
func ProxyForwardCredentials(v bool) ProxyOption {
	return proxy.ForwardCredentials(v)
}
func ProxyEgressPolicy(p vayu.EgressPolicy) ProxyOption { return proxy.EgressPolicy(p) }

func SignWebhook(secret string, body []byte) string { return webhook.Sign(secret, body) }
func VerifyWebhook(secret string, body []byte, signature string) bool {
	return webhook.Verify(secret, body, signature)
}
func WebhookVerify(secret string, opts ...WebhookVerifyOption) vayu.Middleware {
	return webhook.New(secret, opts...)
}
func WebhookSignatureHeader(h string) WebhookVerifyOption { return webhook.SignatureHeader(h) }
func WebhookTimestampTolerance(d time.Duration) WebhookVerifyOption {
	return webhook.TimestampTolerance(d)
}
func WebhookVerifyEnabled(v bool) WebhookVerifyOption { return webhook.Enabled(v) }

func Tenant(opts ...TenantOption) vayu.Middleware { return tenant.New(opts...) }
func TenantHeader(h string) TenantOption          { return tenant.Header(h) }
func TenantQuery(q string) TenantOption           { return tenant.Query(q) }
func TenantRequired(req bool) TenantOption        { return tenant.Required(req) }
func TenantEnabled(v bool) TenantOption           { return tenant.Enabled(v) }

func Actor(extractor func(c vayu.Ctx) (vayu.Principal, bool)) vayu.Middleware {
	return actor.New(extractor)
}
func RequestHash(setHeader ...bool) vayu.Middleware  { return requesthash.New(setHeader...) }
func RequestDedup(ttl time.Duration) vayu.Middleware { return dedup.New(ttl) }
func Policy(eval func(c vayu.Ctx) (allow bool, reason string)) vayu.Middleware {
	return policy.New(eval)
}
func PolicyRule(rule string, message ...string) vayu.Middleware {
	return policy.Rule(rule, message...)
}
func AcceptQuery(param ...string) vayu.Middleware { return acceptquery.New(param...) }
func Privacy() vayu.Middleware                    { return privacy.New() }

// ---- Traffic ----
type LoadShedConfig = loadshed.Config
type LoadShedOption = loadshed.Option
type RetryBudgetConfig = retrybudget.Config
type RetryBudgetOption = retrybudget.Option
type ReplayGuardConfig = replayguard.Config
type ReplayGuardOption = replayguard.Option
type IPReputationStore = ipreputation.Store

func LoadShed(opts ...LoadShedOption) vayu.Middleware      { return loadshed.New(opts...) }
func LoadShedMaxInFlight(n int64) LoadShedOption           { return loadshed.MaxInFlight(n) }
func LoadShedMaxGoroutines(n int) LoadShedOption           { return loadshed.MaxGoroutines(n) }
func LoadShedMaxHeapBytes(b uint64) LoadShedOption         { return loadshed.MaxHeapBytes(b) }
func LoadShedSkip(fn func(c vayu.Ctx) bool) LoadShedOption { return loadshed.Skip(fn) }
func LoadShedEnabled(v bool) LoadShedOption                { return loadshed.Enabled(v) }

func RetryBudget(opts ...RetryBudgetOption) vayu.Middleware {
	return retrybudget.New(opts...)
}
func RetryBudgetHeader(h string) RetryBudgetOption { return retrybudget.Header(h) }
func RetryBudgetRatio(r float64) RetryBudgetOption { return retrybudget.Ratio(r) }
func RetryBudgetEnabled(v bool) RetryBudgetOption  { return retrybudget.Enabled(v) }

func ReplayGuard(opts ...ReplayGuardOption) vayu.Middleware {
	return replayguard.New(opts...)
}
func ReplayGuardWindow(d time.Duration) ReplayGuardOption { return replayguard.Window(d) }
func ReplayGuardRequireHeaders(req bool) ReplayGuardOption {
	return replayguard.RequireHeaders(req)
}
func ReplayGuardEnabled(v bool) ReplayGuardOption { return replayguard.Enabled(v) }

func NewIPReputationStore(banThreshold int, banDuration time.Duration) *IPReputationStore {
	return ipreputation.NewStore(banThreshold, banDuration)
}
func IPReputation(store *IPReputationStore) vayu.Middleware {
	return ipreputation.New(store)
}

func EarlyData() vayu.Middleware   { return earlydata.New() }
func Conditional() vayu.Middleware { return conditional.New() }
func SlowLog(threshold time.Duration, logFn func(method, path string, dur time.Duration)) vayu.Middleware {
	return slowlog.New(threshold, logFn)
}
func CorrelationID(header ...string) vayu.Middleware {
	return correlationid.New(header...)
}
func MountPprof(a *vayu.App, prefix ...string) *vayu.App { return pprof.MountPprof(a, prefix...) }
func MountPprofWithOptions(a *vayu.App, opts ...PprofOption) *vayu.App {
	return pprof.MountPprofWithOptions(a, opts...)
}

type PprofOption = pprof.Option

func PprofPrefix(v string) PprofOption         { return pprof.Prefix(v) }
func PprofAllowRemote(v bool) PprofOption      { return pprof.AllowRemote(v) }
func PprofAuth(mw vayu.Middleware) PprofOption { return pprof.Auth(mw) }

// ---- Parity ----
func Backpressure(maxQueue int) vayu.Middleware { return backpressure.New(maxQueue) }
func Slowloris(maxHeaderTime time.Duration) vayu.Middleware {
	return slowloris.New(maxHeaderTime)
}
func FetchMetadata() vayu.Middleware              { return fetchmetadata.New() }
func HostGuard(allowed ...string) vayu.Middleware { return hostguard.New(allowed...) }

type HTTPSignatureConfig = httpsignature.Config
type HTTPSignatureOption = httpsignature.Option

func HTTPSignature(secret string, opts ...HTTPSignatureOption) vayu.Middleware {
	return httpsignature.New(secret, opts...)
}
func HTTPSignatureRequireTimestamp(v bool) HTTPSignatureOption {
	return httpsignature.RequireTimestamp(v)
}
func HTTPSignatureRequireNonce(v bool) HTTPSignatureOption {
	return httpsignature.RequireNonce(v)
}
func HTTPSignatureRequireBodyDigest(v bool) HTTPSignatureOption {
	return httpsignature.RequireBodyDigest(v)
}
func HTTPSignatureMaxSkew(v time.Duration) HTTPSignatureOption {
	return httpsignature.MaxSkew(v)
}
func SignRequest(secret, method, path string) string {
	return httpsignature.SignRequest(secret, method, path)
}
func ContentDigest() vayu.Middleware { return contentdigest.New() }
func TenantLimit(limit int, window time.Duration, tenantFn func(c vayu.Ctx) string) vayu.Middleware {
	return tenantlimit.New(limit, window, tenantFn)
}
func SlidingWindowLimit(limit int, window time.Duration) vayu.Middleware {
	return slidingwindow.New(limit, window)
}
func Favicon() vayu.Middleware                 { return favicon.New() }
func ServerTiming() vayu.Middleware            { return servertiming.New() }
func DeviceAuth(header string) vayu.Middleware { return deviceauth.New(header) }
