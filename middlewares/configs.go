package middlewares

import (
	"io"
	"time"

	"github.com/oarkflow/vayu"
)

// Config structs + functional options for every middleware.
// Precedence: options > config tree (middlewares.*) > defaults.

// LoggerConfig configures Logger middleware.
type LoggerConfig struct {
	BaseConfig
	Writer     io.Writer
	Format     string
	SkipPaths  []string
	TimeFormat string // text format timestamp layout (default RFC3339)
}

type LoggerOption func(*LoggerConfig)

func LoggerWriter(v io.Writer) LoggerOption            { return func(c *LoggerConfig) { c.Writer = v } }
func LoggerFormat(v string) LoggerOption               { return func(c *LoggerConfig) { c.Format = v } }
func LoggerSkipPaths(v []string) LoggerOption          { return func(c *LoggerConfig) { c.SkipPaths = v } }
func LoggerSkip(fn func(c vayu.Ctx) bool) LoggerOption { return func(c *LoggerConfig) { c.Skip = fn } }
func LoggerErrorHandler(fn func(c vayu.Ctx, err error) error) LoggerOption {
	return func(c *LoggerConfig) { c.ErrorHandler = fn }
}
func LoggerEnabled(v bool) LoggerOption { return func(c *LoggerConfig) { c.Enabled = &v } }
func LoggerTimeFormat(v string) LoggerOption {
	return func(c *LoggerConfig) { c.TimeFormat = v }
}

// RecoverConfig configures Recover middleware.
type RecoverConfig struct {
	BaseConfig
	StackTrace bool
	LogFn      func(v any)
	Message    string
	Status     int // default 500
}

type RecoverOption func(*RecoverConfig)

func RecoverStackTrace(v bool) RecoverOption   { return func(c *RecoverConfig) { c.StackTrace = v } }
func RecoverLogFn(v func(v any)) RecoverOption { return func(c *RecoverConfig) { c.LogFn = v } }
func RecoverMessage(v string) RecoverOption    { return func(c *RecoverConfig) { c.Message = v } }
func RecoverSkip(fn func(c vayu.Ctx) bool) RecoverOption {
	return func(c *RecoverConfig) { c.Skip = fn }
}
func RecoverErrorHandler(fn func(c vayu.Ctx, err error) error) RecoverOption {
	return func(c *RecoverConfig) { c.ErrorHandler = fn }
}
func RecoverEnabled(v bool) RecoverOption { return func(c *RecoverConfig) { c.Enabled = &v } }
func RecoverStatus(v int) RecoverOption   { return func(c *RecoverConfig) { c.Status = v } }

// CORSConfig configures CORS middleware.
type CORSConfig struct {
	BaseConfig
	Origins         []string
	Methods         string
	Headers         string
	ExposedHeaders  string
	Credentials     bool
	MaxAge          int
	PreflightStatus int // default 204
}

type CORSOption func(*CORSConfig)

func CORSOrigins(v []string) CORSOption            { return func(c *CORSConfig) { c.Origins = v } }
func CORSMethods(v string) CORSOption              { return func(c *CORSConfig) { c.Methods = v } }
func CORSHeaders(v string) CORSOption              { return func(c *CORSConfig) { c.Headers = v } }
func CORSExposedHeaders(v string) CORSOption       { return func(c *CORSConfig) { c.ExposedHeaders = v } }
func CORSCredentials(v bool) CORSOption            { return func(c *CORSConfig) { c.Credentials = v } }
func CORSMaxAge(v int) CORSOption                  { return func(c *CORSConfig) { c.MaxAge = v } }
func CORSSkip(fn func(c vayu.Ctx) bool) CORSOption { return func(c *CORSConfig) { c.Skip = fn } }
func CORSErrorHandler(fn func(c vayu.Ctx, err error) error) CORSOption {
	return func(c *CORSConfig) { c.ErrorHandler = fn }
}
func CORSEnabled(v bool) CORSOption { return func(c *CORSConfig) { c.Enabled = &v } }
func CORSPreflightStatus(v int) CORSOption {
	return func(c *CORSConfig) { c.PreflightStatus = v }
}

// RequestIDConfig configures RequestID middleware.
type RequestIDConfig struct {
	BaseConfig
	Header        string
	Generator     func() string
	TrustIncoming *bool
	LocalsKey     string
}

type RequestIDOption func(*RequestIDConfig)

func RequestIDHeader(v string) RequestIDOption { return func(c *RequestIDConfig) { c.Header = v } }
func RequestIDGenerator(v func() string) RequestIDOption {
	return func(c *RequestIDConfig) { c.Generator = v }
}
func RequestIDTrustIncoming(v *bool) RequestIDOption {
	return func(c *RequestIDConfig) { c.TrustIncoming = v }
}
func RequestIDLocalsKey(v string) RequestIDOption {
	return func(c *RequestIDConfig) { c.LocalsKey = v }
}
func RequestIDSkip(fn func(c vayu.Ctx) bool) RequestIDOption {
	return func(c *RequestIDConfig) { c.Skip = fn }
}
func RequestIDErrorHandler(fn func(c vayu.Ctx, err error) error) RequestIDOption {
	return func(c *RequestIDConfig) { c.ErrorHandler = fn }
}
func RequestIDEnabled(v bool) RequestIDOption { return func(c *RequestIDConfig) { c.Enabled = &v } }

// SecureHeadersConfig configures SecureHeaders middleware.
type SecureHeadersConfig struct {
	BaseConfig
	ContentTypeOptions string // default nosniff; "-" omits
	FrameOptions       string
	ReferrerPolicy     string
	HSTS               string
	CSP                string
}

type SecureHeadersOption func(*SecureHeadersConfig)

func SecureHeadersFrameOptions(v string) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.FrameOptions = v }
}
func SecureHeadersReferrerPolicy(v string) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.ReferrerPolicy = v }
}
func SecureHeadersHSTS(v string) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.HSTS = v }
}
func SecureHeadersCSP(v string) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.CSP = v }
}
func SecureHeadersSkip(fn func(c vayu.Ctx) bool) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.Skip = fn }
}
func SecureHeadersErrorHandler(fn func(c vayu.Ctx, err error) error) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.ErrorHandler = fn }
}
func SecureHeadersEnabled(v bool) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.Enabled = &v }
}
func SecureHeadersContentTypeOptions(v string) SecureHeadersOption {
	return func(c *SecureHeadersConfig) { c.ContentTypeOptions = v }
}

// CompressConfig configures Compress middleware.
type CompressConfig struct {
	BaseConfig
	MinBytes             int
	Level                int
	Types                []string // content-type prefixes to compress; empty = all
	AcceptEncodingHeader string   // default Accept-Encoding
	Encoding             string   // default gzip (only supported encoding)
}

type CompressOption func(*CompressConfig)

func CompressMinBytes(v int) CompressOption   { return func(c *CompressConfig) { c.MinBytes = v } }
func CompressLevel(v int) CompressOption      { return func(c *CompressConfig) { c.Level = v } }
func CompressTypes(v []string) CompressOption { return func(c *CompressConfig) { c.Types = v } }
func CompressSkip(fn func(c vayu.Ctx) bool) CompressOption {
	return func(c *CompressConfig) { c.Skip = fn }
}
func CompressErrorHandler(fn func(c vayu.Ctx, err error) error) CompressOption {
	return func(c *CompressConfig) { c.ErrorHandler = fn }
}
func CompressEnabled(v bool) CompressOption { return func(c *CompressConfig) { c.Enabled = &v } }
func CompressAcceptEncodingHeader(v string) CompressOption {
	return func(c *CompressConfig) { c.AcceptEncodingHeader = v }
}
func CompressEncoding(v string) CompressOption {
	return func(c *CompressConfig) { c.Encoding = v }
}

// RateLimitConfig configures RateLimit middleware.
type RateLimitConfig struct {
	BaseConfig
	Limit            int
	Window           time.Duration
	KeyFn            func(c vayu.Ctx) string
	Message          string
	Status           int    // default 429
	RetryAfterHeader string // default Retry-After; "-" omits
}

type RateLimitOption func(*RateLimitConfig)

func RateLimitLimit(v int) RateLimitOption { return func(c *RateLimitConfig) { c.Limit = v } }
func RateLimitWindow(v time.Duration) RateLimitOption {
	return func(c *RateLimitConfig) { c.Window = v }
}
func RateLimitKeyFn(v func(c vayu.Ctx) string) RateLimitOption {
	return func(c *RateLimitConfig) { c.KeyFn = v }
}
func RateLimitMessage(v string) RateLimitOption { return func(c *RateLimitConfig) { c.Message = v } }
func RateLimitSkip(fn func(c vayu.Ctx) bool) RateLimitOption {
	return func(c *RateLimitConfig) { c.Skip = fn }
}
func RateLimitErrorHandler(fn func(c vayu.Ctx, err error) error) RateLimitOption {
	return func(c *RateLimitConfig) { c.ErrorHandler = fn }
}
func RateLimitEnabled(v bool) RateLimitOption { return func(c *RateLimitConfig) { c.Enabled = &v } }
func RateLimitStatus(v int) RateLimitOption   { return func(c *RateLimitConfig) { c.Status = v } }
func RateLimitRetryAfterHeader(v string) RateLimitOption {
	return func(c *RateLimitConfig) { c.RetryAfterHeader = v }
}

// TimeoutConfig configures Timeout middleware.
type TimeoutConfig struct {
	BaseConfig
	Duration time.Duration
	Message  string
	Status   int // default 504
}

type TimeoutOption func(*TimeoutConfig)

func TimeoutDuration(v time.Duration) TimeoutOption { return func(c *TimeoutConfig) { c.Duration = v } }
func TimeoutMessage(v string) TimeoutOption         { return func(c *TimeoutConfig) { c.Message = v } }
func TimeoutSkip(fn func(c vayu.Ctx) bool) TimeoutOption {
	return func(c *TimeoutConfig) { c.Skip = fn }
}
func TimeoutErrorHandler(fn func(c vayu.Ctx, err error) error) TimeoutOption {
	return func(c *TimeoutConfig) { c.ErrorHandler = fn }
}
func TimeoutEnabled(v bool) TimeoutOption { return func(c *TimeoutConfig) { c.Enabled = &v } }
func TimeoutStatus(v int) TimeoutOption   { return func(c *TimeoutConfig) { c.Status = v } }

// CacheControlConfig configures CacheControl middleware.
type CacheControlConfig struct {
	BaseConfig
	Value  string
	Header string // default Cache-Control
}

type CacheControlOption func(*CacheControlConfig)

func CacheControlValue(v string) CacheControlOption {
	return func(c *CacheControlConfig) { c.Value = v }
}
func CacheControlSkip(fn func(c vayu.Ctx) bool) CacheControlOption {
	return func(c *CacheControlConfig) { c.Skip = fn }
}
func CacheControlErrorHandler(fn func(c vayu.Ctx, err error) error) CacheControlOption {
	return func(c *CacheControlConfig) { c.ErrorHandler = fn }
}
func CacheControlEnabled(v bool) CacheControlOption {
	return func(c *CacheControlConfig) { c.Enabled = &v }
}
func CacheControlHeader(v string) CacheControlOption {
	return func(c *CacheControlConfig) { c.Header = v }
}

// BasicAuthConfig configures BasicAuth middleware.
type BasicAuthConfig struct {
	BaseConfig
	Realm     string
	Users     map[string]string
	LocalsKey string
	Header    string // default Authorization
	Message   string // default unauthorized
	Status    int    // default 401
}

type BasicAuthOption func(*BasicAuthConfig)

func BasicAuthRealm(v string) BasicAuthOption { return func(c *BasicAuthConfig) { c.Realm = v } }
func BasicAuthUsers(v map[string]string) BasicAuthOption {
	return func(c *BasicAuthConfig) { c.Users = v }
}
func BasicAuthLocalsKey(v string) BasicAuthOption {
	return func(c *BasicAuthConfig) { c.LocalsKey = v }
}
func BasicAuthSkip(fn func(c vayu.Ctx) bool) BasicAuthOption {
	return func(c *BasicAuthConfig) { c.Skip = fn }
}
func BasicAuthErrorHandler(fn func(c vayu.Ctx, err error) error) BasicAuthOption {
	return func(c *BasicAuthConfig) { c.ErrorHandler = fn }
}
func BasicAuthEnabled(v bool) BasicAuthOption { return func(c *BasicAuthConfig) { c.Enabled = &v } }
func BasicAuthHeader(v string) BasicAuthOption {
	return func(c *BasicAuthConfig) { c.Header = v }
}
func BasicAuthMessage(v string) BasicAuthOption {
	return func(c *BasicAuthConfig) { c.Message = v }
}
func BasicAuthStatus(v int) BasicAuthOption { return func(c *BasicAuthConfig) { c.Status = v } }

// JWTAuthConfig configures JWTAuth middleware.
type JWTAuthConfig struct {
	BaseConfig
	Secret    string
	Header    string
	Scheme    string
	LocalsKey string
	Message   string // default unauthorized (missing/bad scheme)
	Status    int    // default 401
}

type JWTAuthOption func(*JWTAuthConfig)

func JWTAuthSecret(v string) JWTAuthOption    { return func(c *JWTAuthConfig) { c.Secret = v } }
func JWTAuthHeader(v string) JWTAuthOption    { return func(c *JWTAuthConfig) { c.Header = v } }
func JWTAuthScheme(v string) JWTAuthOption    { return func(c *JWTAuthConfig) { c.Scheme = v } }
func JWTAuthLocalsKey(v string) JWTAuthOption { return func(c *JWTAuthConfig) { c.LocalsKey = v } }
func JWTAuthSkip(fn func(c vayu.Ctx) bool) JWTAuthOption {
	return func(c *JWTAuthConfig) { c.Skip = fn }
}
func JWTAuthErrorHandler(fn func(c vayu.Ctx, err error) error) JWTAuthOption {
	return func(c *JWTAuthConfig) { c.ErrorHandler = fn }
}
func JWTAuthEnabled(v bool) JWTAuthOption { return func(c *JWTAuthConfig) { c.Enabled = &v } }
func JWTAuthMessage(v string) JWTAuthOption {
	return func(c *JWTAuthConfig) { c.Message = v }
}
func JWTAuthStatus(v int) JWTAuthOption { return func(c *JWTAuthConfig) { c.Status = v } }

// ResponseCacheConfig configures ResponseCache middleware.
type ResponseCacheConfig struct {
	BaseConfig
	TTL        time.Duration
	KeyFn      func(c vayu.Ctx) string
	Methods    []string
	HeaderName string
	HitValue   string // default HIT
	MissValue  string // default MISS
}

type ResponseCacheOption func(*ResponseCacheConfig)

func ResponseCacheTTL(v time.Duration) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.TTL = v }
}
func ResponseCacheKeyFn(v func(c vayu.Ctx) string) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.KeyFn = v }
}
func ResponseCacheMethods(v []string) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.Methods = v }
}
func ResponseCacheHeaderName(v string) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.HeaderName = v }
}
func ResponseCacheSkip(fn func(c vayu.Ctx) bool) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.Skip = fn }
}
func ResponseCacheErrorHandler(fn func(c vayu.Ctx, err error) error) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.ErrorHandler = fn }
}
func ResponseCacheEnabled(v bool) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.Enabled = &v }
}
func ResponseCacheHitValue(v string) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.HitValue = v }
}
func ResponseCacheMissValue(v string) ResponseCacheOption {
	return func(c *ResponseCacheConfig) { c.MissValue = v }
}

// HelmetConfig configures Helmet middleware.
type HelmetConfig struct {
	BaseConfig
	CSP                 string
	FrameOptions        string
	HSTS                string
	ContentTypeOptions  string // default nosniff; "-" omits
	ReferrerPolicy      string // default no-referrer; "-" omits
	XSSProtection       string // default 0; "-" omits
	CrossOriginOpener   string // default same-origin; "-" omits
	CrossOriginResource string // default same-origin; "-" omits
	CrossOriginEmbedder string // unset omits
	PermissionsPolicy   string // unset omits
}

type HelmetOption func(*HelmetConfig)

func HelmetCSP(v string) HelmetOption                  { return func(c *HelmetConfig) { c.CSP = v } }
func HelmetFrameOptions(v string) HelmetOption         { return func(c *HelmetConfig) { c.FrameOptions = v } }
func HelmetHSTS(v string) HelmetOption                 { return func(c *HelmetConfig) { c.HSTS = v } }
func HelmetSkip(fn func(c vayu.Ctx) bool) HelmetOption { return func(c *HelmetConfig) { c.Skip = fn } }
func HelmetErrorHandler(fn func(c vayu.Ctx, err error) error) HelmetOption {
	return func(c *HelmetConfig) { c.ErrorHandler = fn }
}
func HelmetEnabled(v bool) HelmetOption { return func(c *HelmetConfig) { c.Enabled = &v } }
func HelmetContentTypeOptions(v string) HelmetOption {
	return func(c *HelmetConfig) { c.ContentTypeOptions = v }
}
func HelmetReferrerPolicy(v string) HelmetOption {
	return func(c *HelmetConfig) { c.ReferrerPolicy = v }
}
func HelmetXSSProtection(v string) HelmetOption {
	return func(c *HelmetConfig) { c.XSSProtection = v }
}
func HelmetCrossOriginOpener(v string) HelmetOption {
	return func(c *HelmetConfig) { c.CrossOriginOpener = v }
}
func HelmetCrossOriginResource(v string) HelmetOption {
	return func(c *HelmetConfig) { c.CrossOriginResource = v }
}
func HelmetCrossOriginEmbedder(v string) HelmetOption {
	return func(c *HelmetConfig) { c.CrossOriginEmbedder = v }
}
func HelmetPermissionsPolicy(v string) HelmetOption {
	return func(c *HelmetConfig) { c.PermissionsPolicy = v }
}

// IPAllowConfig configures IPAllow middleware.
type IPAllowConfig struct {
	BaseConfig
	IPs     []string
	Message string
	Status  int // default 403
}

type IPAllowOption func(*IPAllowConfig)

func IPAllowIPs(v []string) IPAllowOption   { return func(c *IPAllowConfig) { c.IPs = v } }
func IPAllowMessage(v string) IPAllowOption { return func(c *IPAllowConfig) { c.Message = v } }
func IPAllowSkip(fn func(c vayu.Ctx) bool) IPAllowOption {
	return func(c *IPAllowConfig) { c.Skip = fn }
}
func IPAllowErrorHandler(fn func(c vayu.Ctx, err error) error) IPAllowOption {
	return func(c *IPAllowConfig) { c.ErrorHandler = fn }
}
func IPAllowEnabled(v bool) IPAllowOption { return func(c *IPAllowConfig) { c.Enabled = &v } }
func IPAllowStatus(v int) IPAllowOption   { return func(c *IPAllowConfig) { c.Status = v } }

// IPDenyConfig configures IPDeny middleware.
type IPDenyConfig struct {
	BaseConfig
	IPs     []string
	Message string
	Status  int // default 403
}

type IPDenyOption func(*IPDenyConfig)

func IPDenyIPs(v []string) IPDenyOption                { return func(c *IPDenyConfig) { c.IPs = v } }
func IPDenyMessage(v string) IPDenyOption              { return func(c *IPDenyConfig) { c.Message = v } }
func IPDenySkip(fn func(c vayu.Ctx) bool) IPDenyOption { return func(c *IPDenyConfig) { c.Skip = fn } }
func IPDenyErrorHandler(fn func(c vayu.Ctx, err error) error) IPDenyOption {
	return func(c *IPDenyConfig) { c.ErrorHandler = fn }
}
func IPDenyEnabled(v bool) IPDenyOption { return func(c *IPDenyConfig) { c.Enabled = &v } }
func IPDenyStatus(v int) IPDenyOption   { return func(c *IPDenyConfig) { c.Status = v } }

// MaintenanceConfig configures Maintenance middleware.
type MaintenanceConfig struct {
	BaseConfig
	RetryAfter       string
	AllowPaths       []string
	Message          string
	Status           int
	RetryAfterHeader string // default Retry-After; "-" omits
}

type MaintenanceOption func(*MaintenanceConfig)

func MaintenanceRetryAfter(v string) MaintenanceOption {
	return func(c *MaintenanceConfig) { c.RetryAfter = v }
}
func MaintenanceAllowPaths(v []string) MaintenanceOption {
	return func(c *MaintenanceConfig) { c.AllowPaths = v }
}
func MaintenanceMessage(v string) MaintenanceOption {
	return func(c *MaintenanceConfig) { c.Message = v }
}
func MaintenanceStatus(v int) MaintenanceOption { return func(c *MaintenanceConfig) { c.Status = v } }
func MaintenanceSkip(fn func(c vayu.Ctx) bool) MaintenanceOption {
	return func(c *MaintenanceConfig) { c.Skip = fn }
}
func MaintenanceErrorHandler(fn func(c vayu.Ctx, err error) error) MaintenanceOption {
	return func(c *MaintenanceConfig) { c.ErrorHandler = fn }
}
func MaintenanceEnabled(v bool) MaintenanceOption {
	return func(c *MaintenanceConfig) { c.Enabled = &v }
}
func MaintenanceRetryAfterHeader(v string) MaintenanceOption {
	return func(c *MaintenanceConfig) { c.RetryAfterHeader = v }
}

// APIVersionConfig configures APIVersion middleware.
type APIVersionConfig struct {
	BaseConfig
	Header       string
	Default      string
	LocalsKey    string
	AcceptHeader string // default Accept; "-" disables Accept parsing
}

type APIVersionOption func(*APIVersionConfig)

func APIVersionHeader(v string) APIVersionOption  { return func(c *APIVersionConfig) { c.Header = v } }
func APIVersionDefault(v string) APIVersionOption { return func(c *APIVersionConfig) { c.Default = v } }
func APIVersionLocalsKey(v string) APIVersionOption {
	return func(c *APIVersionConfig) { c.LocalsKey = v }
}
func APIVersionSkip(fn func(c vayu.Ctx) bool) APIVersionOption {
	return func(c *APIVersionConfig) { c.Skip = fn }
}
func APIVersionErrorHandler(fn func(c vayu.Ctx, err error) error) APIVersionOption {
	return func(c *APIVersionConfig) { c.ErrorHandler = fn }
}
func APIVersionEnabled(v bool) APIVersionOption { return func(c *APIVersionConfig) { c.Enabled = &v } }
func APIVersionAcceptHeader(v string) APIVersionOption {
	return func(c *APIVersionConfig) { c.AcceptHeader = v }
}

// AuditLogConfig configures AuditLog middleware.
type AuditLogConfig struct {
	BaseConfig
	Fn func(c vayu.Ctx, status int, dur time.Duration)
}

type AuditLogOption func(*AuditLogConfig)

func AuditLogFn(v func(c vayu.Ctx, status int, dur time.Duration)) AuditLogOption {
	return func(c *AuditLogConfig) { c.Fn = v }
}
func AuditLogSkip(fn func(c vayu.Ctx) bool) AuditLogOption {
	return func(c *AuditLogConfig) { c.Skip = fn }
}
func AuditLogErrorHandler(fn func(c vayu.Ctx, err error) error) AuditLogOption {
	return func(c *AuditLogConfig) { c.ErrorHandler = fn }
}
func AuditLogEnabled(v bool) AuditLogOption { return func(c *AuditLogConfig) { c.Enabled = &v } }

// ConcurrencyLimitConfig configures ConcurrencyLimit middleware.
type ConcurrencyLimitConfig struct {
	BaseConfig
	Limit   int
	Message string
	Status  int // default 503
}

type ConcurrencyLimitOption func(*ConcurrencyLimitConfig)

func ConcurrencyLimitLimit(v int) ConcurrencyLimitOption {
	return func(c *ConcurrencyLimitConfig) { c.Limit = v }
}
func ConcurrencyLimitMessage(v string) ConcurrencyLimitOption {
	return func(c *ConcurrencyLimitConfig) { c.Message = v }
}
func ConcurrencyLimitSkip(fn func(c vayu.Ctx) bool) ConcurrencyLimitOption {
	return func(c *ConcurrencyLimitConfig) { c.Skip = fn }
}
func ConcurrencyLimitErrorHandler(fn func(c vayu.Ctx, err error) error) ConcurrencyLimitOption {
	return func(c *ConcurrencyLimitConfig) { c.ErrorHandler = fn }
}
func ConcurrencyLimitEnabled(v bool) ConcurrencyLimitOption {
	return func(c *ConcurrencyLimitConfig) { c.Enabled = &v }
}
func ConcurrencyLimitStatus(v int) ConcurrencyLimitOption {
	return func(c *ConcurrencyLimitConfig) { c.Status = v }
}

// PerIPRateLimitConfig configures PerIPRateLimit middleware.
type PerIPRateLimitConfig struct {
	BaseConfig
	Limit            int
	Window           time.Duration
	Message          string
	Status           int    // default 429
	RetryAfter       string // default "1"
	RetryAfterHeader string // default Retry-After; "-" omits
	KeyFn            func(c vayu.Ctx) string
}

type PerIPRateLimitOption func(*PerIPRateLimitConfig)

func PerIPRateLimitLimit(v int) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.Limit = v }
}
func PerIPRateLimitWindow(v time.Duration) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.Window = v }
}
func PerIPRateLimitMessage(v string) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.Message = v }
}
func PerIPRateLimitSkip(fn func(c vayu.Ctx) bool) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.Skip = fn }
}
func PerIPRateLimitErrorHandler(fn func(c vayu.Ctx, err error) error) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.ErrorHandler = fn }
}
func PerIPRateLimitEnabled(v bool) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.Enabled = &v }
}
func PerIPRateLimitStatus(v int) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.Status = v }
}
func PerIPRateLimitRetryAfter(v string) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.RetryAfter = v }
}
func PerIPRateLimitRetryAfterHeader(v string) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.RetryAfterHeader = v }
}
func PerIPRateLimitKeyFn(v func(c vayu.Ctx) string) PerIPRateLimitOption {
	return func(c *PerIPRateLimitConfig) { c.KeyFn = v }
}

// CSRFConfig configures CSRF middleware.
type CSRFConfig struct {
	BaseConfig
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

type CSRFOption func(*CSRFConfig)

func CSRFCookieName(v string) CSRFOption           { return func(c *CSRFConfig) { c.CookieName = v } }
func CSRFHeaderName(v string) CSRFOption           { return func(c *CSRFConfig) { c.HeaderName = v } }
func CSRFFormField(v string) CSRFOption            { return func(c *CSRFConfig) { c.FormField = v } }
func CSRFSameSite(v string) CSRFOption             { return func(c *CSRFConfig) { c.SameSite = v } }
func CSRFSecure(v bool) CSRFOption                 { return func(c *CSRFConfig) { c.Secure = v } }
func CSRFPath(v string) CSRFOption                 { return func(c *CSRFConfig) { c.Path = v } }
func CSRFDomain(v string) CSRFOption               { return func(c *CSRFConfig) { c.Domain = v } }
func CSRFMaxAge(v int) CSRFOption                  { return func(c *CSRFConfig) { c.MaxAge = v } }
func CSRFLocalsKey(v string) CSRFOption            { return func(c *CSRFConfig) { c.LocalsKey = v } }
func CSRFSkip(fn func(c vayu.Ctx) bool) CSRFOption { return func(c *CSRFConfig) { c.Skip = fn } }
func CSRFErrorHandler(fn func(c vayu.Ctx, err error) error) CSRFOption {
	return func(c *CSRFConfig) { c.ErrorHandler = fn }
}
func CSRFEnabled(v bool) CSRFOption   { return func(c *CSRFConfig) { c.Enabled = &v } }
func CSRFMessage(v string) CSRFOption { return func(c *CSRFConfig) { c.Message = v } }
func CSRFStatus(v int) CSRFOption     { return func(c *CSRFConfig) { c.Status = v } }
func CSRFSafeMethods(v []string) CSRFOption {
	return func(c *CSRFConfig) { c.SafeMethods = v }
}
func CSRFAuthHeaders(v []string) CSRFOption {
	return func(c *CSRFConfig) { c.AuthHeaders = v }
}

// BotGuardConfig configures BotGuard middleware.
type BotGuardConfig struct {
	BaseConfig
	Blocklist []string
	Message   string
	Header    string // default User-Agent
	Status    int    // default 403
}

type BotGuardOption func(*BotGuardConfig)

func BotGuardBlocklist(v []string) BotGuardOption { return func(c *BotGuardConfig) { c.Blocklist = v } }
func BotGuardMessage(v string) BotGuardOption     { return func(c *BotGuardConfig) { c.Message = v } }
func BotGuardSkip(fn func(c vayu.Ctx) bool) BotGuardOption {
	return func(c *BotGuardConfig) { c.Skip = fn }
}
func BotGuardErrorHandler(fn func(c vayu.Ctx, err error) error) BotGuardOption {
	return func(c *BotGuardConfig) { c.ErrorHandler = fn }
}
func BotGuardEnabled(v bool) BotGuardOption { return func(c *BotGuardConfig) { c.Enabled = &v } }
func BotGuardHeader(v string) BotGuardOption {
	return func(c *BotGuardConfig) { c.Header = v }
}
func BotGuardStatus(v int) BotGuardOption { return func(c *BotGuardConfig) { c.Status = v } }

// APIKeyAuthConfig configures APIKeyAuth middleware.
type APIKeyAuthConfig struct {
	BaseConfig
	Header         string
	Message        string
	LocalsKey      string // default api_owner
	Status         int    // default 401
	FallbackHeader string // default Authorization; "-" disables fallback
	FallbackScheme string // default Bearer
}

type APIKeyAuthOption func(*APIKeyAuthConfig)

func APIKeyAuthHeader(v string) APIKeyAuthOption  { return func(c *APIKeyAuthConfig) { c.Header = v } }
func APIKeyAuthMessage(v string) APIKeyAuthOption { return func(c *APIKeyAuthConfig) { c.Message = v } }
func APIKeyAuthSkip(fn func(c vayu.Ctx) bool) APIKeyAuthOption {
	return func(c *APIKeyAuthConfig) { c.Skip = fn }
}
func APIKeyAuthErrorHandler(fn func(c vayu.Ctx, err error) error) APIKeyAuthOption {
	return func(c *APIKeyAuthConfig) { c.ErrorHandler = fn }
}
func APIKeyAuthEnabled(v bool) APIKeyAuthOption { return func(c *APIKeyAuthConfig) { c.Enabled = &v } }
func APIKeyAuthLocalsKey(v string) APIKeyAuthOption {
	return func(c *APIKeyAuthConfig) { c.LocalsKey = v }
}
func APIKeyAuthStatus(v int) APIKeyAuthOption {
	return func(c *APIKeyAuthConfig) { c.Status = v }
}
func APIKeyAuthFallbackHeader(v string) APIKeyAuthOption {
	return func(c *APIKeyAuthConfig) { c.FallbackHeader = v }
}
func APIKeyAuthFallbackScheme(v string) APIKeyAuthOption {
	return func(c *APIKeyAuthConfig) { c.FallbackScheme = v }
}

// RequireAuthConfig configures RequireAuth middleware.
type RequireAuthConfig struct {
	BaseConfig
	Message        string
	RedirectPath   string
	Status         int    // default 401
	UserLocalsKey  string // default user_id (via CurrentUser session too)
	OwnerLocalsKey string // default api_owner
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

// ChaosConfig configures Chaos middleware.
type ChaosConfig struct {
	BaseConfig
	Latency   time.Duration
	ErrorRate float64
	Message   string
	Status    int // default 503
}

type ChaosOption func(*ChaosConfig)

func ChaosLatency(v time.Duration) ChaosOption       { return func(c *ChaosConfig) { c.Latency = v } }
func ChaosErrorRate(v float64) ChaosOption           { return func(c *ChaosConfig) { c.ErrorRate = v } }
func ChaosMessage(v string) ChaosOption              { return func(c *ChaosConfig) { c.Message = v } }
func ChaosSkip(fn func(c vayu.Ctx) bool) ChaosOption { return func(c *ChaosConfig) { c.Skip = fn } }
func ChaosErrorHandler(fn func(c vayu.Ctx, err error) error) ChaosOption {
	return func(c *ChaosConfig) { c.ErrorHandler = fn }
}
func ChaosEnabled(v bool) ChaosOption { return func(c *ChaosConfig) { c.Enabled = &v } }
func ChaosStatus(v int) ChaosOption   { return func(c *ChaosConfig) { c.Status = v } }

// AdaptiveConcurrencyConfig configures AdaptiveConcurrency middleware.
type AdaptiveConcurrencyConfig struct {
	BaseConfig
	Initial       int
	Message       string
	Status        int           // default 503
	FastThreshold time.Duration // faster than this grows limit; default 50ms
	SlowThreshold time.Duration // slower than this shrinks limit; default 500ms
}

type AdaptiveConcurrencyOption func(*AdaptiveConcurrencyConfig)

func AdaptiveConcurrencyInitial(v int) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.Initial = v }
}
func AdaptiveConcurrencyMessage(v string) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.Message = v }
}
func AdaptiveConcurrencySkip(fn func(c vayu.Ctx) bool) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.Skip = fn }
}
func AdaptiveConcurrencyErrorHandler(fn func(c vayu.Ctx, err error) error) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.ErrorHandler = fn }
}
func AdaptiveConcurrencyEnabled(v bool) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.Enabled = &v }
}
func AdaptiveConcurrencyStatus(v int) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.Status = v }
}
func AdaptiveConcurrencyFastThreshold(v time.Duration) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.FastThreshold = v }
}
func AdaptiveConcurrencySlowThreshold(v time.Duration) AdaptiveConcurrencyOption {
	return func(c *AdaptiveConcurrencyConfig) { c.SlowThreshold = v }
}

// CoalesceConfig configures Coalesce middleware.
type CoalesceConfig struct {
	BaseConfig
	KeyFn   func(c vayu.Ctx) string
	Methods []string
}

type CoalesceOption func(*CoalesceConfig)

func CoalesceKeyFn(v func(c vayu.Ctx) string) CoalesceOption {
	return func(c *CoalesceConfig) { c.KeyFn = v }
}
func CoalesceMethods(v []string) CoalesceOption { return func(c *CoalesceConfig) { c.Methods = v } }
func CoalesceSkip(fn func(c vayu.Ctx) bool) CoalesceOption {
	return func(c *CoalesceConfig) { c.Skip = fn }
}
func CoalesceErrorHandler(fn func(c vayu.Ctx, err error) error) CoalesceOption {
	return func(c *CoalesceConfig) { c.ErrorHandler = fn }
}
func CoalesceEnabled(v bool) CoalesceOption { return func(c *CoalesceConfig) { c.Enabled = &v } }

// RewriteConfig configures Rewrite middleware.
type RewriteConfig struct {
	BaseConfig
	Rules  map[string]string
	Status int
}

type RewriteOption func(*RewriteConfig)

func RewriteRules(v map[string]string) RewriteOption { return func(c *RewriteConfig) { c.Rules = v } }
func RewriteStatus(v int) RewriteOption              { return func(c *RewriteConfig) { c.Status = v } }
func RewriteSkip(fn func(c vayu.Ctx) bool) RewriteOption {
	return func(c *RewriteConfig) { c.Skip = fn }
}
func RewriteErrorHandler(fn func(c vayu.Ctx, err error) error) RewriteOption {
	return func(c *RewriteConfig) { c.ErrorHandler = fn }
}
func RewriteEnabled(v bool) RewriteOption { return func(c *RewriteConfig) { c.Enabled = &v } }

// HTTPSRedirectConfig configures HTTPSRedirect middleware.
type HTTPSRedirectConfig struct {
	BaseConfig
	Status      int    // default 301
	ProtoHeader string // default X-Forwarded-Proto
	ProtoValue  string // value meaning plain http; default http
	Scheme      string // redirect scheme; default https
}

type HTTPSRedirectOption func(*HTTPSRedirectConfig)

func HTTPSRedirectStatus(v int) HTTPSRedirectOption {
	return func(c *HTTPSRedirectConfig) { c.Status = v }
}
func HTTPSRedirectSkip(fn func(c vayu.Ctx) bool) HTTPSRedirectOption {
	return func(c *HTTPSRedirectConfig) { c.Skip = fn }
}
func HTTPSRedirectErrorHandler(fn func(c vayu.Ctx, err error) error) HTTPSRedirectOption {
	return func(c *HTTPSRedirectConfig) { c.ErrorHandler = fn }
}
func HTTPSRedirectEnabled(v bool) HTTPSRedirectOption {
	return func(c *HTTPSRedirectConfig) { c.Enabled = &v }
}
func HTTPSRedirectProtoHeader(v string) HTTPSRedirectOption {
	return func(c *HTTPSRedirectConfig) { c.ProtoHeader = v }
}
func HTTPSRedirectProtoValue(v string) HTTPSRedirectOption {
	return func(c *HTTPSRedirectConfig) { c.ProtoValue = v }
}
func HTTPSRedirectScheme(v string) HTTPSRedirectOption {
	return func(c *HTTPSRedirectConfig) { c.Scheme = v }
}

// WWWRedirectConfig configures WWWRedirect middleware.
type WWWRedirectConfig struct {
	BaseConfig
	ToWWW  bool
	Status int
	Scheme string // default https
	Prefix string // default www.
}

type WWWRedirectOption func(*WWWRedirectConfig)

func WWWRedirectToWWW(v bool) WWWRedirectOption { return func(c *WWWRedirectConfig) { c.ToWWW = v } }
func WWWRedirectStatus(v int) WWWRedirectOption { return func(c *WWWRedirectConfig) { c.Status = v } }
func WWWRedirectSkip(fn func(c vayu.Ctx) bool) WWWRedirectOption {
	return func(c *WWWRedirectConfig) { c.Skip = fn }
}
func WWWRedirectErrorHandler(fn func(c vayu.Ctx, err error) error) WWWRedirectOption {
	return func(c *WWWRedirectConfig) { c.ErrorHandler = fn }
}
func WWWRedirectEnabled(v bool) WWWRedirectOption {
	return func(c *WWWRedirectConfig) { c.Enabled = &v }
}
func WWWRedirectScheme(v string) WWWRedirectOption {
	return func(c *WWWRedirectConfig) { c.Scheme = v }
}
func WWWRedirectPrefix(v string) WWWRedirectOption {
	return func(c *WWWRedirectConfig) { c.Prefix = v }
}

// TrailingSlashRedirectConfig configures TrailingSlashRedirect middleware.
type TrailingSlashRedirectConfig struct {
	BaseConfig
	Add    bool
	Status int
}

type TrailingSlashRedirectOption func(*TrailingSlashRedirectConfig)

func TrailingSlashAdd(v bool) TrailingSlashRedirectOption {
	return func(c *TrailingSlashRedirectConfig) { c.Add = v }
}
func TrailingSlashStatus(v int) TrailingSlashRedirectOption {
	return func(c *TrailingSlashRedirectConfig) { c.Status = v }
}
func TrailingSlashRedirectSkip(fn func(c vayu.Ctx) bool) TrailingSlashRedirectOption {
	return func(c *TrailingSlashRedirectConfig) { c.Skip = fn }
}
func TrailingSlashRedirectErrorHandler(fn func(c vayu.Ctx, err error) error) TrailingSlashRedirectOption {
	return func(c *TrailingSlashRedirectConfig) { c.ErrorHandler = fn }
}
func TrailingSlashRedirectEnabled(v bool) TrailingSlashRedirectOption {
	return func(c *TrailingSlashRedirectConfig) { c.Enabled = &v }
}

// MethodOverrideConfig configures MethodOverride middleware.
type MethodOverrideConfig struct {
	BaseConfig
	Header        string
	FormField     string   // "-" disables form lookup
	SourceMethods []string // default [POST]
}

type MethodOverrideOption func(*MethodOverrideConfig)

func MethodOverrideHeader(v string) MethodOverrideOption {
	return func(c *MethodOverrideConfig) { c.Header = v }
}
func MethodOverrideFormField(v string) MethodOverrideOption {
	return func(c *MethodOverrideConfig) { c.FormField = v }
}
func MethodOverrideSkip(fn func(c vayu.Ctx) bool) MethodOverrideOption {
	return func(c *MethodOverrideConfig) { c.Skip = fn }
}
func MethodOverrideErrorHandler(fn func(c vayu.Ctx, err error) error) MethodOverrideOption {
	return func(c *MethodOverrideConfig) { c.ErrorHandler = fn }
}
func MethodOverrideEnabled(v bool) MethodOverrideOption {
	return func(c *MethodOverrideConfig) { c.Enabled = &v }
}
func MethodOverrideSourceMethods(v []string) MethodOverrideOption {
	return func(c *MethodOverrideConfig) { c.SourceMethods = v }
}

// BodyLimitConfig configures BodyLimit middleware.
type BodyLimitConfig struct {
	BaseConfig
	Max     int64
	Message string
	Status  int // default 413
}

type BodyLimitOption func(*BodyLimitConfig)

func BodyLimitMax(v int64) BodyLimitOption      { return func(c *BodyLimitConfig) { c.Max = v } }
func BodyLimitMessage(v string) BodyLimitOption { return func(c *BodyLimitConfig) { c.Message = v } }
func BodyLimitSkip(fn func(c vayu.Ctx) bool) BodyLimitOption {
	return func(c *BodyLimitConfig) { c.Skip = fn }
}
func BodyLimitErrorHandler(fn func(c vayu.Ctx, err error) error) BodyLimitOption {
	return func(c *BodyLimitConfig) { c.ErrorHandler = fn }
}
func BodyLimitEnabled(v bool) BodyLimitOption { return func(c *BodyLimitConfig) { c.Enabled = &v } }
func BodyLimitStatus(v int) BodyLimitOption   { return func(c *BodyLimitConfig) { c.Status = v } }

// NoCacheConfig configures NoCache middleware.
type NoCacheConfig struct {
	BaseConfig
	Value  string
	Header string // default Cache-Control
}

type NoCacheOption func(*NoCacheConfig)

func NoCacheValue(v string) NoCacheOption { return func(c *NoCacheConfig) { c.Value = v } }
func NoCacheSkip(fn func(c vayu.Ctx) bool) NoCacheOption {
	return func(c *NoCacheConfig) { c.Skip = fn }
}
func NoCacheErrorHandler(fn func(c vayu.Ctx, err error) error) NoCacheOption {
	return func(c *NoCacheConfig) { c.ErrorHandler = fn }
}
func NoCacheEnabled(v bool) NoCacheOption { return func(c *NoCacheConfig) { c.Enabled = &v } }
func NoCacheHeader(v string) NoCacheOption {
	return func(c *NoCacheConfig) { c.Header = v }
}

// ResponseTimeConfig configures ResponseTime middleware.
type ResponseTimeConfig struct {
	BaseConfig
	Header string
	Suffix string // default ms
}

type ResponseTimeOption func(*ResponseTimeConfig)

func ResponseTimeHeader(v string) ResponseTimeOption {
	return func(c *ResponseTimeConfig) { c.Header = v }
}
func ResponseTimeSkip(fn func(c vayu.Ctx) bool) ResponseTimeOption {
	return func(c *ResponseTimeConfig) { c.Skip = fn }
}
func ResponseTimeErrorHandler(fn func(c vayu.Ctx, err error) error) ResponseTimeOption {
	return func(c *ResponseTimeConfig) { c.ErrorHandler = fn }
}
func ResponseTimeEnabled(v bool) ResponseTimeOption {
	return func(c *ResponseTimeConfig) { c.Enabled = &v }
}
func ResponseTimeSuffix(v string) ResponseTimeOption {
	return func(c *ResponseTimeConfig) { c.Suffix = v }
}

// RealIPConfig configures RealIP middleware.
type RealIPConfig struct {
	BaseConfig
	Trusted   []string
	LocalsKey string
}

type RealIPOption func(*RealIPConfig)

func RealIPTrusted(v []string) RealIPOption            { return func(c *RealIPConfig) { c.Trusted = v } }
func RealIPLocalsKey(v string) RealIPOption            { return func(c *RealIPConfig) { c.LocalsKey = v } }
func RealIPSkip(fn func(c vayu.Ctx) bool) RealIPOption { return func(c *RealIPConfig) { c.Skip = fn } }
func RealIPErrorHandler(fn func(c vayu.Ctx, err error) error) RealIPOption {
	return func(c *RealIPConfig) { c.ErrorHandler = fn }
}
func RealIPEnabled(v bool) RealIPOption { return func(c *RealIPConfig) { c.Enabled = &v } }

// VersionConfig configures Version middleware.
type VersionConfig struct {
	BaseConfig
	Header            string
	LocalsKey         string // default api_version
	DeprecationHeader string // default Deprecation; "-" omits
	SunsetHeader      string // default Sunset; "-" omits
	LinkHeader        string // default Link; "-" omits
	Message           string // sunset message; %s = version, %s = successor
	Status            int    // default 410
}

type VersionOption func(*VersionConfig)

func VersionHeader(v string) VersionOption { return func(c *VersionConfig) { c.Header = v } }
func VersionSkip(fn func(c vayu.Ctx) bool) VersionOption {
	return func(c *VersionConfig) { c.Skip = fn }
}
func VersionErrorHandler(fn func(c vayu.Ctx, err error) error) VersionOption {
	return func(c *VersionConfig) { c.ErrorHandler = fn }
}
func VersionEnabled(v bool) VersionOption { return func(c *VersionConfig) { c.Enabled = &v } }
func VersionLocalsKey(v string) VersionOption {
	return func(c *VersionConfig) { c.LocalsKey = v }
}
func VersionDeprecationHeader(v string) VersionOption {
	return func(c *VersionConfig) { c.DeprecationHeader = v }
}
func VersionSunsetHeader(v string) VersionOption {
	return func(c *VersionConfig) { c.SunsetHeader = v }
}
func VersionLinkHeader(v string) VersionOption {
	return func(c *VersionConfig) { c.LinkHeader = v }
}
func VersionMessage(v string) VersionOption {
	return func(c *VersionConfig) { c.Message = v }
}
func VersionStatus(v int) VersionOption { return func(c *VersionConfig) { c.Status = v } }

// AuthBearerConfig configures AuthBearerWithConfig. AuthBearer(tokens...)
// keeps working with defaults; use this form for header/scheme/message.
type AuthBearerConfig struct {
	BaseConfig
	Tokens    []string
	Header    string // default Authorization
	Scheme    string // default Bearer; "-" = raw token in header
	Message   string // default unauthorized
	Status    int    // default 401
	Challenge string // WWW-Authenticate value; default = Scheme; "-" omits
	LocalsKey string // if set, matched token stored under this key
}

type AuthBearerOption func(*AuthBearerConfig)

func AuthBearerTokens(v []string) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.Tokens = v }
}
func AuthBearerHeader(v string) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.Header = v }
}
func AuthBearerScheme(v string) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.Scheme = v }
}
func AuthBearerMessage(v string) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.Message = v }
}
func AuthBearerStatus(v int) AuthBearerOption { return func(c *AuthBearerConfig) { c.Status = v } }
func AuthBearerChallenge(v string) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.Challenge = v }
}
func AuthBearerLocalsKey(v string) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.LocalsKey = v }
}
func AuthBearerSkip(fn func(c vayu.Ctx) bool) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.Skip = fn }
}
func AuthBearerErrorHandler(fn func(c vayu.Ctx, err error) error) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.ErrorHandler = fn }
}
func AuthBearerEnabled(v bool) AuthBearerOption {
	return func(c *AuthBearerConfig) { c.Enabled = &v }
}

// AuthAPIKeyConfig configures AuthAPIKeyWithConfig.
type AuthAPIKeyConfig struct {
	BaseConfig
	Keys      []string
	Header    string // default X-Api-Key
	Message   string // default unauthorized
	Status    int    // default 401
	Challenge string // WWW-Authenticate value; default Bearer; "-" omits
	LocalsKey string // if set, matched key stored under this key
}

type AuthAPIKeyOption func(*AuthAPIKeyConfig)

func AuthAPIKeyKeys(v []string) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.Keys = v }
}
func AuthAPIKeyHeader(v string) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.Header = v }
}
func AuthAPIKeyMessage(v string) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.Message = v }
}
func AuthAPIKeyStatus(v int) AuthAPIKeyOption { return func(c *AuthAPIKeyConfig) { c.Status = v } }
func AuthAPIKeyChallenge(v string) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.Challenge = v }
}
func AuthAPIKeyLocalsKey(v string) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.LocalsKey = v }
}
func AuthAPIKeySkip(fn func(c vayu.Ctx) bool) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.Skip = fn }
}
func AuthAPIKeyErrorHandler(fn func(c vayu.Ctx, err error) error) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.ErrorHandler = fn }
}
func AuthAPIKeyEnabled(v bool) AuthAPIKeyOption {
	return func(c *AuthAPIKeyConfig) { c.Enabled = &v }
}

// AuthFuncConfig configures AuthFuncWithConfig.
type AuthFuncConfig struct {
	BaseConfig
	Validate  func(c vayu.Ctx) bool
	Message   string // default unauthorized
	Status    int    // default 401
	Challenge string // WWW-Authenticate value; default Bearer; "-" omits
}

type AuthFuncOption func(*AuthFuncConfig)

func AuthFuncValidate(v func(c vayu.Ctx) bool) AuthFuncOption {
	return func(c *AuthFuncConfig) { c.Validate = v }
}
func AuthFuncMessage(v string) AuthFuncOption {
	return func(c *AuthFuncConfig) { c.Message = v }
}
func AuthFuncStatus(v int) AuthFuncOption { return func(c *AuthFuncConfig) { c.Status = v } }
func AuthFuncChallenge(v string) AuthFuncOption {
	return func(c *AuthFuncConfig) { c.Challenge = v }
}
func AuthFuncSkip(fn func(c vayu.Ctx) bool) AuthFuncOption {
	return func(c *AuthFuncConfig) { c.Skip = fn }
}
func AuthFuncErrorHandler(fn func(c vayu.Ctx, err error) error) AuthFuncOption {
	return func(c *AuthFuncConfig) { c.ErrorHandler = fn }
}
func AuthFuncEnabled(v bool) AuthFuncOption {
	return func(c *AuthFuncConfig) { c.Enabled = &v }
}

// RequirePermissionConfig configures RequirePermission.
type RequirePermissionConfig struct {
	BaseConfig
	LocalsKey string // default role
	Message   string // default "forbidden: missing %s" (%s = permission)
	Status    int    // default 403
}

type RequirePermissionOption func(*RequirePermissionConfig)

func RequirePermissionLocalsKey(v string) RequirePermissionOption {
	return func(c *RequirePermissionConfig) { c.LocalsKey = v }
}
func RequirePermissionMessage(v string) RequirePermissionOption {
	return func(c *RequirePermissionConfig) { c.Message = v }
}
func RequirePermissionStatus(v int) RequirePermissionOption {
	return func(c *RequirePermissionConfig) { c.Status = v }
}
func RequirePermissionSkip(fn func(c vayu.Ctx) bool) RequirePermissionOption {
	return func(c *RequirePermissionConfig) { c.Skip = fn }
}
func RequirePermissionErrorHandler(fn func(c vayu.Ctx, err error) error) RequirePermissionOption {
	return func(c *RequirePermissionConfig) { c.ErrorHandler = fn }
}
func RequirePermissionEnabled(v bool) RequirePermissionOption {
	return func(c *RequirePermissionConfig) { c.Enabled = &v }
}

// CircuitBreakerConfig configures CircuitBreaker.Middleware.
type CircuitBreakerConfig struct {
	BaseConfig
	Threshold int           // 0 = struct field / default 5
	Reset     time.Duration // 0 = struct field / default 30s
	Message   string        // default "circuit open"
	Status    int           // default 503
}

type CircuitBreakerOption func(*CircuitBreakerConfig)

func CircuitBreakerThreshold(v int) CircuitBreakerOption {
	return func(c *CircuitBreakerConfig) { c.Threshold = v }
}
func CircuitBreakerReset(v time.Duration) CircuitBreakerOption {
	return func(c *CircuitBreakerConfig) { c.Reset = v }
}
func CircuitBreakerMessage(v string) CircuitBreakerOption {
	return func(c *CircuitBreakerConfig) { c.Message = v }
}
func CircuitBreakerStatus(v int) CircuitBreakerOption {
	return func(c *CircuitBreakerConfig) { c.Status = v }
}
func CircuitBreakerSkip(fn func(c vayu.Ctx) bool) CircuitBreakerOption {
	return func(c *CircuitBreakerConfig) { c.Skip = fn }
}
func CircuitBreakerErrorHandler(fn func(c vayu.Ctx, err error) error) CircuitBreakerOption {
	return func(c *CircuitBreakerConfig) { c.ErrorHandler = fn }
}
func CircuitBreakerEnabled(v bool) CircuitBreakerOption {
	return func(c *CircuitBreakerConfig) { c.Enabled = &v }
}

// I18nConfig configures I18n.Middleware.
type I18nConfig struct {
	BaseConfig
	Header        string // default Accept-Language
	LocalsKey     string // default locale
	TranslatorKey string // default t
	QueryParam    string // if set, ?param=xx wins over header
	CookieName    string // if set, cookie wins over header (after query)
}

type I18nOption func(*I18nConfig)

func I18nHeader(v string) I18nOption { return func(c *I18nConfig) { c.Header = v } }
func I18nLocalsKey(v string) I18nOption {
	return func(c *I18nConfig) { c.LocalsKey = v }
}
func I18nTranslatorKey(v string) I18nOption {
	return func(c *I18nConfig) { c.TranslatorKey = v }
}
func I18nQueryParam(v string) I18nOption {
	return func(c *I18nConfig) { c.QueryParam = v }
}
func I18nCookieName(v string) I18nOption {
	return func(c *I18nConfig) { c.CookieName = v }
}
func I18nSkip(fn func(c vayu.Ctx) bool) I18nOption {
	return func(c *I18nConfig) { c.Skip = fn }
}
func I18nErrorHandler(fn func(c vayu.Ctx, err error) error) I18nOption {
	return func(c *I18nConfig) { c.ErrorHandler = fn }
}
func I18nEnabled(v bool) I18nOption { return func(c *I18nConfig) { c.Enabled = &v } }

// MeteringConfig configures MeteringMiddleware.
type MeteringConfig struct {
	BaseConfig
	RequestsMetric string // default requests; "-" disables
	BytesMetric    string // default bytes_out; "-" disables
}

type MeteringOption func(*MeteringConfig)

func MeteringRequestsMetric(v string) MeteringOption {
	return func(c *MeteringConfig) { c.RequestsMetric = v }
}
func MeteringBytesMetric(v string) MeteringOption {
	return func(c *MeteringConfig) { c.BytesMetric = v }
}
func MeteringSkip(fn func(c vayu.Ctx) bool) MeteringOption {
	return func(c *MeteringConfig) { c.Skip = fn }
}
func MeteringErrorHandler(fn func(c vayu.Ctx, err error) error) MeteringOption {
	return func(c *MeteringConfig) { c.ErrorHandler = fn }
}
func MeteringEnabled(v bool) MeteringOption {
	return func(c *MeteringConfig) { c.Enabled = &v }
}

// SkipAuthConfig configures SkipAuthMiddleware.
type SkipAuthConfig struct {
	BaseConfig
	LocalsKey string // default skip_auth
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

// StaticPrecompressedConfig configures StaticPrecompressed route mounter.
type StaticPrecompressedConfig struct {
	BaseConfig
	AcceptEncodingHeader string            // default Accept-Encoding
	Encodings            map[string]string // encoding -> file extension; default br/.br, gzip/.gz
}

type StaticPrecompressedOption func(*StaticPrecompressedConfig)

func StaticPrecompressedAcceptEncodingHeader(v string) StaticPrecompressedOption {
	return func(c *StaticPrecompressedConfig) { c.AcceptEncodingHeader = v }
}
func StaticPrecompressedEncodings(v map[string]string) StaticPrecompressedOption {
	return func(c *StaticPrecompressedConfig) { c.Encodings = v }
}
func StaticPrecompressedSkip(fn func(c vayu.Ctx) bool) StaticPrecompressedOption {
	return func(c *StaticPrecompressedConfig) { c.Skip = fn }
}
func StaticPrecompressedEnabled(v bool) StaticPrecompressedOption {
	return func(c *StaticPrecompressedConfig) { c.Enabled = &v }
}
