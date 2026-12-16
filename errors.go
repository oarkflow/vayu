package vayu

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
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

// AppError is the rich error type.
type AppError struct {
	Code      string
	Category  string // validation|auth|notfound|conflict|ratelimit|internal|external|timeout
	Status    int
	Message   string
	Cause     error
	Fields    map[string]any
	Retryable bool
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

// renderError is the default error renderer (problem+json capable).
func (a *App) renderError(c *ctx, err error) {
	status := ErrorStatus(err)
	msg := err.Error()
	var ae *AppError
	var he *HTTPError
	code := ErrorCode(err)
	if errors.As(err, &ae) {
		msg = ae.Message
	} else if errors.As(err, &he) {
		msg = he.Message
	}
	c.status = status
	if strings.Contains(c.Get("Accept"), "application/problem+json") {
		c.contentType = "application/problem+json"
		_ = c.JSONMap(Map{
			"type": "about:blank", "title": msg, "status": status,
			"code": code, "detail": msg, "instance": c.path,
		})
	} else {
		_ = c.JSONMap(Map{"error": msg, "code": code, "status": status})
	}
	c.status = status
}
