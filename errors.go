package vayu

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// ---- Comprehensive error framework (zero-dependency) ----
//
//	type AppError struct { Code, Category, Status, Message, Cause,
//	                       Fields, Stack, Retryable }
//	Constructors: NewError(code,...), Wrap(err, code, msg),
//	BadRequest/Unauthorized/... (dx.go), Err(status,msg) compat.
//	Registry: RegisterErrorCode(code, status, category) for plugins.
//	Handling: app.OnErrorHandler(fn) chain; default renders
//	problem+json (RFC 9457) or JSON {error,code,status}.
//	Classification: IsRetryable, IsClientError, IsServerError,
//	ErrorCode(err), ErrorStatus(err).

// Environment controls how much diagnostic detail is exposed in error responses.
type Environment string

const (
	EnvProduction  Environment = "production"
	EnvStaging     Environment = "staging"
	EnvDevelopment Environment = "development"
	EnvTest        Environment = "test"
)

func (e Environment) debugAllowed() bool {
	switch strings.ToLower(string(e)) {
	case "dev", "devel", "development", "local", "test", "testing":
		return true
	default:
		return false
	}
}

// ErrorKind classifies failures for policy, metrics, alerting, and retry logic.
type ErrorKind string

const (
	KindBadRequest     ErrorKind = "bad_request"
	KindAuth           ErrorKind = "auth"
	KindPermission     ErrorKind = "permission"
	KindNotFound       ErrorKind = "not_found"
	KindConflict       ErrorKind = "conflict"
	KindValidation     ErrorKind = "validation"
	KindRateLimit      ErrorKind = "rate_limit"
	KindTimeout        ErrorKind = "timeout"
	KindDependency     ErrorKind = "dependency"
	KindCapacity       ErrorKind = "capacity"
	KindPanic          ErrorKind = "panic"
	KindInternal       ErrorKind = "internal"
	KindProtocol       ErrorKind = "protocol"
	KindUnavailable    ErrorKind = "unavailable"
	KindNotImplemented ErrorKind = "not_implemented"
)

// ErrorSeverity identifies operational urgency without changing HTTP status.
type ErrorSeverity string

const (
	SeverityInfo     ErrorSeverity = "info"
	SeverityWarning  ErrorSeverity = "warning"
	SeverityError    ErrorSeverity = "error"
	SeverityCritical ErrorSeverity = "critical"
)

// ErrorOptions controls problem-detail rendering, redaction, and debug exposure.
type ErrorOptions struct {
	Environment      Environment
	ExposeDebug      bool
	ExposeStackTrace bool
	ExposeCauses     bool
	ProblemTypeBase  string
	IncludeRequestID bool
	IncludeTimestamp bool
	IncludeInstance  bool
	LogInternal      bool
	Redact           func(string) string
}

func (o ErrorOptions) normalize() ErrorOptions {
	if o.Environment == "" {
		o.Environment = EnvProduction
	}
	if o.ProblemTypeBase == "" {
		o.ProblemTypeBase = "about:blank"
	} else {
		o.ProblemTypeBase = strings.TrimRight(o.ProblemTypeBase, "/")
	}
	if o.Redact == nil {
		o.Redact = RedactSecrets
	}
	if o.Environment.debugAllowed() {
		o.ExposeDebug = true
	}
	return o
}

// SetErrorOptions configures environment-aware error rendering and redaction.
func (a *App) SetErrorOptions(opts ErrorOptions) *App {
	a.errorOpts = opts.normalize()
	a.hasErrorOpts = true
	return a
}

// ErrorOptions returns the active ErrorOptions for the app.
func (a *App) ErrorOptions() ErrorOptions {
	if a != nil && a.hasErrorOpts {
		return a.errorOpts
	}
	return (ErrorOptions{
		IncludeRequestID: true,
		IncludeTimestamp: true,
		IncludeInstance:  true,
	}).normalize()
}

// AppError is the rich error type.
type AppError struct {
	Code      string
	Category  string // validation|auth|notfound|conflict|ratelimit|internal|external|timeout
	Status    int
	Message   string
	Cause     error
	Details   any
	Headers   map[string]string
	Kind      ErrorKind
	Severity  ErrorSeverity
	Fields    map[string]any
	Meta      map[string]any
	Retryable bool
	internal  bool
	stack     []uintptr
}

func (e *AppError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}
func (e *AppError) Unwrap() error { return e.Cause }

// Stack returns formatted stack frames captured at creation.
func (e *AppError) Stack() string {
	if len(e.stack) == 0 {
		return ""
	}
	frames := runtime.CallersFrames(e.stack)
	var b strings.Builder
	for {
		f, more := frames.Next()
		fmt.Fprintf(&b, "%s\n\t%s:%d\n", f.Function, f.File, f.Line)
		if !more {
			break
		}
	}
	return b.String()
}

// WithField adds a structured field (chainable).
func (e *AppError) WithField(k string, v any) *AppError {
	if e.Fields == nil {
		e.Fields = map[string]any{}
	}
	e.Fields[k] = v
	return e
}

func (e *AppError) WithCause(err error) *AppError     { e.Cause = err; return e }
func (e *AppError) WithDetails(details any) *AppError { e.Details = details; return e }
func (e *AppError) WithKind(k ErrorKind) *AppError    { e.Kind = k; return e }
func (e *AppError) WithSeverity(s ErrorSeverity) *AppError {
	e.Severity = s
	return e
}
func (e *AppError) WithRetryable(r bool) *AppError { e.Retryable = r; return e }
func (e *AppError) WithHeader(k, v string) *AppError {
	if e.Headers == nil {
		e.Headers = make(map[string]string, 1)
	}
	e.Headers[k] = v
	return e
}
func (e *AppError) WithMeta(k string, v any) *AppError {
	if e.Meta == nil {
		e.Meta = make(map[string]any, 1)
	}
	e.Meta[k] = v
	return e
}

var (
	errMu       sync.RWMutex
	errRegistry = map[string]struct {
		Status   int
		Category string
	}{
		"bad_request":  {400, "validation"},
		"unauthorized": {401, "auth"},
		"forbidden":    {403, "auth"},
		"not_found":    {404, "notfound"},
		"conflict":     {409, "conflict"},
		"validation":   {422, "validation"},
		"rate_limited": {429, "ratelimit"},
		"internal":     {500, "internal"},
		"bad_gateway":  {502, "external"},
		"unavailable":  {503, "external"},
		"timeout":      {504, "timeout"},
	}
)

// RegisterErrorCode adds a plugin/app error code mapping.
func RegisterErrorCode(code string, status int, category string) {
	errMu.Lock()
	defer errMu.Unlock()
	errRegistry[code] = struct {
		Status   int
		Category string
	}{status, category}
}

func captureStack() []uintptr {
	pcs := make([]uintptr, 16)
	n := runtime.Callers(4, pcs)
	return pcs[:n]
}

// NewError creates an AppError from a registered code.
func NewError(code, message string) *AppError {
	errMu.RLock()
	def, ok := errRegistry[code]
	errMu.RUnlock()
	status, category := 500, "internal"
	if ok {
		status, category = def.Status, def.Category
	}
	return &AppError{
		Code: code, Category: category, Status: status,
		Message: message, Retryable: status >= 502,
		stack: captureStack(),
	}
}

// Wrap wraps a cause with code+message.
func Wrap(err error, code, message string) *AppError {
	e := NewError(code, message)
	e.Cause = err
	return e
}

// ErrorCode extracts the code from any error ("" if none).
func ErrorCode(err error) string {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae.Code
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return fmt.Sprintf("http_%d", he.Status)
	}
	return ""
}

// ErrorStatus extracts HTTP status (500 default).
func ErrorStatus(err error) int {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae.Status
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 500
}

func IsRetryable(err error) bool {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae.Retryable
	}
	s := ErrorStatus(err)
	return s == 429 || s >= 502
}
func IsClientError(err error) bool { s := ErrorStatus(err); return s >= 400 && s < 500 }
func IsServerError(err error) bool { return ErrorStatus(err) >= 500 }

// ErrorHandlerFunc renders/handles an error; return true if handled.
type ErrorHandlerFunc func(c Ctx, err error) bool

// OnErrorHandler appends to the error-handler chain (plugins use this).
func (a *App) OnErrorHandler(fn ErrorHandlerFunc) *App {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.errorHandlers = append(a.errorHandlers, fn)
	return a
}

// RedactSecrets masks common sensitive tokens, passwords, and URL credentials.
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
	lower := strings.ToLower(s)
	// Mask Bearer tokens
	if idx := strings.Index(lower, "bearer "); idx >= 0 {
		rest := s[idx+7:]
		end := strings.IndexAny(rest, " \t\r\n,;\"'")
		if end < 0 {
			s = s[:idx+7] + "[REDACTED]"
		} else {
			s = s[:idx+7] + "[REDACTED]" + rest[end:]
		}
		lower = strings.ToLower(s)
	}
	// Mask key=value secrets
	for _, key := range []string{"password=", "passwd=", "secret=", "token=", "api_key=", "apikey="} {
		for {
			idx := strings.Index(lower, key)
			if idx < 0 {
				break
			}
			valStart := idx + len(key)
			rest := s[valStart:]
			if strings.HasPrefix(rest, "[REDACTED]") {
				break
			}
			end := strings.IndexAny(rest, " \t\r\n,&;\"'")
			if end < 0 {
				s = s[:valStart] + "[REDACTED]"
			} else {
				s = s[:valStart] + "[REDACTED]" + rest[end:]
			}
			lower = strings.ToLower(s)
		}
	}
	return s
}

// ClassifyError converts standard Go, network, and JSON errors into structured *AppError.
func ClassifyError(err error) *AppError {
	if err == nil {
		return nil
	}
	var ae *AppError
	if errors.As(err, &ae) {
		return ae
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return &AppError{
			Code:      fmt.Sprintf("http_%d", he.Status),
			Status:    he.Status,
			Message:   he.Message,
			Retryable: he.Status == 429 || he.Status >= 502,
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return Wrap(err, "timeout", "request timed out").WithKind(KindTimeout).WithSeverity(SeverityWarning).WithRetryable(true)
	}
	if errors.Is(err, context.Canceled) {
		return &AppError{Code: "canceled", Category: "timeout", Status: 499, Message: "request canceled", Cause: err, Kind: KindTimeout}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return Wrap(err, "timeout", "network timeout").WithKind(KindTimeout).WithSeverity(SeverityWarning).WithRetryable(true)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return Wrap(err, "not_found", "resource not found").WithKind(KindNotFound).WithSeverity(SeverityInfo)
	}
	var synErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &synErr) || errors.As(err, &typeErr) {
		return Wrap(err, "bad_request", "malformed JSON payload").WithKind(KindBadRequest).WithSeverity(SeverityInfo)
	}
	ae = Wrap(err, "internal", err.Error()).WithKind(KindInternal).WithSeverity(SeverityError)
	ae.internal = true
	return ae
}

// renderError is the default error renderer (problem+json capable).
func (a *App) renderError(c *ctx, err error) {
	opts := a.ErrorOptions()
	ae := ClassifyError(err)
	status := ae.Status
	if status == 0 {
		status = 500
	}
	for k, v := range ae.Headers {
		c.Set(k, v)
	}
	msg := ae.Message
	if msg == "" {
		msg = "internal server error"
	}
	if !opts.ExposeDebug && ae.internal && status >= 500 {
		msg = "internal server error"
	} else if opts.Redact != nil {
		msg = opts.Redact(msg)
	}
	if opts.LogInternal && status >= 500 {
		fields := Map{"status": status, "code": ae.Code, "path": c.path}
		if ae.Cause != nil && opts.Redact != nil {
			fields["cause"] = opts.Redact(ae.Cause.Error())
		}
		a.ActiveLogger().Error("http error", fields)
	}
	code := ae.Code
	c.status = status
	if strings.Contains(c.Get("Accept"), "application/problem+json") {
		c.contentType = "application/problem+json"
		problemType := opts.ProblemTypeBase
		if problemType != "about:blank" && code != "" {
			problemType = problemType + "/" + code
		}
		payload := Map{
			"type":   problemType,
			"title":  msg,
			"status": status,
			"code":   code,
			"detail": msg,
		}
		if opts.IncludeInstance {
			payload["instance"] = c.path
		}
		if opts.IncludeRequestID {
			if rid := c.Get("X-Request-Id"); rid != "" {
				payload["request_id"] = rid
			}
		}
		if opts.IncludeTimestamp {
			payload["timestamp"] = time.Now().UTC().Format(time.RFC3339)
		}
		if ae.Details != nil {
			payload["details"] = ae.Details
		}
		if opts.ExposeDebug {
			if opts.ExposeCauses && ae.Cause != nil {
				payload["cause"] = opts.Redact(ae.Cause.Error())
			}
			if opts.ExposeStackTrace {
				if st := ae.Stack(); st != "" {
					payload["stack"] = st
				}
			}
		}
		_ = c.JSONMap(payload)
	} else {
		payload := Map{"error": msg, "code": code, "status": status}
		if ae.Details != nil {
			payload["details"] = ae.Details
		}
		if opts.IncludeRequestID {
			if rid := c.Get("X-Request-Id"); rid != "" {
				payload["request_id"] = rid
			}
		}
		if opts.ExposeDebug && opts.ExposeCauses && ae.Cause != nil {
			payload["cause"] = opts.Redact(ae.Cause.Error())
		}
		_ = c.JSONMap(payload)
	}
	c.status = status
}
