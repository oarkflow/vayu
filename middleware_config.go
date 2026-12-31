package vayu

import "time"

// MiddlewareBaseConfig is shared by every core-hosted middleware config:
// Skip predicate, ErrorHandler, Enabled toggle. The mw package
// has the same shape (mw.BaseConfig) for its mw.
type MiddlewareBaseConfig struct {
	Skip         func(c Ctx) bool
	ErrorHandler func(c Ctx, err error) error
	Enabled      *bool
}

func (b MiddlewareBaseConfig) skipped(c Ctx) bool {
	if b.Enabled != nil && !*b.Enabled {
		return true
	}
	return b.Skip != nil && b.Skip(c)
}

func (b MiddlewareBaseConfig) fail(c Ctx, err error) error {
	if b.ErrorHandler != nil {
		return b.ErrorHandler(c, err)
	}
	return err
}

func middlewareBoolPtr(v bool) *bool { return &v }

// IdempotencyConfig configures Idempotency middleware.
type IdempotencyConfig struct {
	MiddlewareBaseConfig
	Header        string   // default Idempotency-Key
	ExemptMethods []string // default [GET]
	ReplayHeader  string   // if set, replayed responses carry "<header>: true"
	KeyFn         func(c Ctx) string
}

type IdempotencyOption func(*IdempotencyConfig)

func IdempotencyHeader(v string) IdempotencyOption {
	return func(c *IdempotencyConfig) { c.Header = v }
}
func IdempotencyExemptMethods(v []string) IdempotencyOption {
	return func(c *IdempotencyConfig) { c.ExemptMethods = v }
}
func IdempotencyReplayHeader(v string) IdempotencyOption {
	return func(c *IdempotencyConfig) { c.ReplayHeader = v }
}
func IdempotencyKeyFn(v func(c Ctx) string) IdempotencyOption {
	return func(c *IdempotencyConfig) { c.KeyFn = v }
}
func IdempotencySkip(fn func(c Ctx) bool) IdempotencyOption {
	return func(c *IdempotencyConfig) { c.Skip = fn }
}
func IdempotencyErrorHandler(fn func(c Ctx, err error) error) IdempotencyOption {
	return func(c *IdempotencyConfig) { c.ErrorHandler = fn }
}
func IdempotencyEnabled(v bool) IdempotencyOption {
	return func(c *IdempotencyConfig) { c.Enabled = middlewareBoolPtr(v) }
}

// WasmTransformConfig configures WasmTransform middleware.
type WasmTransformConfig struct {
	MiddlewareBaseConfig
	MemoryOffset     int    // guest memory offset for body; default 1024
	TooLargeMessage  string // default "body too large for wasm transform"
	TooLargeStatus   int    // default 413
	ErrorPrefix      string // default "wasm transform: "
	BadLengthMessage string // default "wasm transform: bad length"
	ErrorStatus      int    // default 500
}

type WasmTransformOption func(*WasmTransformConfig)

func WasmTransformMemoryOffset(v int) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.MemoryOffset = v }
}
func WasmTransformTooLargeMessage(v string) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.TooLargeMessage = v }
}
func WasmTransformTooLargeStatus(v int) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.TooLargeStatus = v }
}
func WasmTransformErrorPrefix(v string) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.ErrorPrefix = v }
}
func WasmTransformBadLengthMessage(v string) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.BadLengthMessage = v }
}
func WasmTransformErrorStatus(v int) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.ErrorStatus = v }
}
func WasmTransformSkip(fn func(c Ctx) bool) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.Skip = fn }
}
func WasmTransformErrorHandler(fn func(c Ctx, err error) error) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.ErrorHandler = fn }
}
func WasmTransformEnabled(v bool) WasmTransformOption {
	return func(c *WasmTransformConfig) { c.Enabled = middlewareBoolPtr(v) }
}

// MetricsMiddlewareConfig configures App.MetricsMiddleware.
type MetricsMiddlewareConfig struct {
	MiddlewareBaseConfig
	SkipPaths []string
}

type MetricsMiddlewareOption func(*MetricsMiddlewareConfig)

func MetricsMiddlewareSkipPaths(v []string) MetricsMiddlewareOption {
	return func(c *MetricsMiddlewareConfig) { c.SkipPaths = v }
}
func MetricsMiddlewareSkip(fn func(c Ctx) bool) MetricsMiddlewareOption {
	return func(c *MetricsMiddlewareConfig) { c.Skip = fn }
}
func MetricsMiddlewareErrorHandler(fn func(c Ctx, err error) error) MetricsMiddlewareOption {
	return func(c *MetricsMiddlewareConfig) { c.ErrorHandler = fn }
}
func MetricsMiddlewareEnabled(v bool) MetricsMiddlewareOption {
	return func(c *MetricsMiddlewareConfig) { c.Enabled = middlewareBoolPtr(v) }
}

// TracingMiddlewareConfig configures App.TracingMiddleware.
type TracingMiddlewareConfig struct {
	MiddlewareBaseConfig
	Header         string // incoming trace header; default Traceparent
	ResponseHeader string // default Traceparent; "-" omits
	SkipPaths      []string
	SpanNameFn     func(c Ctx) string
}

type TracingMiddlewareOption func(*TracingMiddlewareConfig)

func TracingMiddlewareHeader(v string) TracingMiddlewareOption {
	return func(c *TracingMiddlewareConfig) { c.Header = v }
}
func TracingMiddlewareResponseHeader(v string) TracingMiddlewareOption {
	return func(c *TracingMiddlewareConfig) { c.ResponseHeader = v }
}
func TracingMiddlewareSkipPaths(v []string) TracingMiddlewareOption {
	return func(c *TracingMiddlewareConfig) { c.SkipPaths = v }
}
func TracingMiddlewareSpanNameFn(v func(c Ctx) string) TracingMiddlewareOption {
	return func(c *TracingMiddlewareConfig) { c.SpanNameFn = v }
}
func TracingMiddlewareSkip(fn func(c Ctx) bool) TracingMiddlewareOption {
	return func(c *TracingMiddlewareConfig) { c.Skip = fn }
}
func TracingMiddlewareErrorHandler(fn func(c Ctx, err error) error) TracingMiddlewareOption {
	return func(c *TracingMiddlewareConfig) { c.ErrorHandler = fn }
}
func TracingMiddlewareEnabled(v bool) TracingMiddlewareOption {
	return func(c *TracingMiddlewareConfig) { c.Enabled = middlewareBoolPtr(v) }
}

// RequestLoggerConfig configures App.RequestLogger.
type RequestLoggerConfig struct {
	MiddlewareBaseConfig
	Message         string // log message; default "request"
	RequestIDHeader string // default X-Request-Id
	Format          string // "json" (default), "text", or "logfmt"
	TimeFormat      string // time layout; default time.RFC3339
	UTC             bool   // format timestamps in UTC (default true)
	Logger          Logger // optional custom Logger; defaults to app.ActiveLogger()
	SkipPaths       []string
}

type RequestLoggerOption func(*RequestLoggerConfig)

func RequestLoggerMessage(v string) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.Message = v }
}
func RequestLoggerRequestIDHeader(v string) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.RequestIDHeader = v }
}
func RequestLoggerFormat(v string) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.Format = v }
}
func RequestLoggerTimeFormat(v string) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.TimeFormat = v }
}
func RequestLoggerUTC(v bool) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.UTC = v }
}
func RequestLoggerLogger(l Logger) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.Logger = l }
}
func RequestLoggerSkipPaths(v []string) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.SkipPaths = v }
}
func RequestLoggerSkip(fn func(c Ctx) bool) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.Skip = fn }
}
func RequestLoggerErrorHandler(fn func(c Ctx, err error) error) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.ErrorHandler = fn }
}
func RequestLoggerEnabled(v bool) RequestLoggerOption {
	return func(c *RequestLoggerConfig) { c.Enabled = middlewareBoolPtr(v) }
}

// PrometheusMiddlewareConfig configures App.PrometheusMiddleware.
type PrometheusMiddlewareConfig struct {
	MiddlewareBaseConfig
	RequestsMetric string // default http_requests_total
	DurationMetric string // default http_request_duration_seconds
	SkipPaths      []string
}

type PrometheusMiddlewareOption func(*PrometheusMiddlewareConfig)

func PrometheusMiddlewareRequestsMetric(v string) PrometheusMiddlewareOption {
	return func(c *PrometheusMiddlewareConfig) { c.RequestsMetric = v }
}
func PrometheusMiddlewareDurationMetric(v string) PrometheusMiddlewareOption {
	return func(c *PrometheusMiddlewareConfig) { c.DurationMetric = v }
}
func PrometheusMiddlewareSkipPaths(v []string) PrometheusMiddlewareOption {
	return func(c *PrometheusMiddlewareConfig) { c.SkipPaths = v }
}
func PrometheusMiddlewareSkip(fn func(c Ctx) bool) PrometheusMiddlewareOption {
	return func(c *PrometheusMiddlewareConfig) { c.Skip = fn }
}
func PrometheusMiddlewareErrorHandler(fn func(c Ctx, err error) error) PrometheusMiddlewareOption {
	return func(c *PrometheusMiddlewareConfig) { c.ErrorHandler = fn }
}
func PrometheusMiddlewareEnabled(v bool) PrometheusMiddlewareOption {
	return func(c *PrometheusMiddlewareConfig) { c.Enabled = middlewareBoolPtr(v) }
}

// SpanTracingMiddlewareConfig configures App.SpanTracingMiddleware.
type SpanTracingMiddlewareConfig struct {
	MiddlewareBaseConfig
	Header          string // response trace-id header; default X-Trace-Id; "-" omits
	SkipPaths       []string
	SpanNameFn      func(c Ctx) string
	StatusAttribute string // default http.status
}

type SpanTracingMiddlewareOption func(*SpanTracingMiddlewareConfig)

func SpanTracingMiddlewareHeader(v string) SpanTracingMiddlewareOption {
	return func(c *SpanTracingMiddlewareConfig) { c.Header = v }
}
func SpanTracingMiddlewareSkipPaths(v []string) SpanTracingMiddlewareOption {
	return func(c *SpanTracingMiddlewareConfig) { c.SkipPaths = v }
}
func SpanTracingMiddlewareSpanNameFn(v func(c Ctx) string) SpanTracingMiddlewareOption {
	return func(c *SpanTracingMiddlewareConfig) { c.SpanNameFn = v }
}
func SpanTracingMiddlewareStatusAttribute(v string) SpanTracingMiddlewareOption {
	return func(c *SpanTracingMiddlewareConfig) { c.StatusAttribute = v }
}
func SpanTracingMiddlewareSkip(fn func(c Ctx) bool) SpanTracingMiddlewareOption {
	return func(c *SpanTracingMiddlewareConfig) { c.Skip = fn }
}
func SpanTracingMiddlewareErrorHandler(fn func(c Ctx, err error) error) SpanTracingMiddlewareOption {
	return func(c *SpanTracingMiddlewareConfig) { c.ErrorHandler = fn }
}
func SpanTracingMiddlewareEnabled(v bool) SpanTracingMiddlewareOption {
	return func(c *SpanTracingMiddlewareConfig) { c.Enabled = middlewareBoolPtr(v) }
}

// SessionOption configures Sessions middleware (on top of SessionConfig).
type SessionOption func(*SessionConfig)

func SessionCookieName(v string) SessionOption {
	return func(c *SessionConfig) { c.CookieName = v }
}
func SessionTTL(v time.Duration) SessionOption {
	return func(c *SessionConfig) { c.TTL = v }
}
func SessionIdleTTL(v time.Duration) SessionOption {
	return func(c *SessionConfig) { c.IdleTTL = v }
}
func SessionRolling(v bool) SessionOption {
	return func(c *SessionConfig) { c.Rolling = v }
}
func SessionSecure(v bool) SessionOption {
	return func(c *SessionConfig) { c.Secure = v }
}
func SessionSameSite(v string) SessionOption {
	return func(c *SessionConfig) { c.SameSite = v }
}
func SessionDomain(v string) SessionOption {
	return func(c *SessionConfig) { c.Domain = v }
}
func SessionPath(v string) SessionOption {
	return func(c *SessionConfig) { c.Path = v }
}
func SessionSecret(v string) SessionOption {
	return func(c *SessionConfig) { c.Secret = v }
}
func SessionWithStore(v Store) SessionOption {
	return func(c *SessionConfig) { c.Store = v }
}
func SessionSkip(fn func(c Ctx) bool) SessionOption {
	return func(c *SessionConfig) { c.Skip = fn }
}
func SessionErrorHandler(fn func(c Ctx, err error) error) SessionOption {
	return func(c *SessionConfig) { c.ErrorHandler = fn }
}
func SessionRequireSigned(v bool) SessionOption {
	return func(c *SessionConfig) { c.RequireSigned = v }
}
func SessionInsecureAllowHTTP(v bool) SessionOption {
	return func(c *SessionConfig) { c.InsecureAllowHTTP = v }
}
func SessionEnabled(v bool) SessionOption {
	return func(c *SessionConfig) { c.Enabled = middlewareBoolPtr(v) }
}

func skipPath(paths []string, p string) bool {
	for _, x := range paths {
		if x == p {
			return true
		}
	}
	return false
}
