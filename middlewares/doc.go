// Package middlewares contains all Vayu middlewares: auth, security,
// CORS, rate limiting, compression, rewrite, resilience, hardening.
//
// Importing this package also enables Config{Hardened:true}.
package middlewares

import (
	"sync"

	"github.com/oarkflow/vayu"
)

var (
	hardenedApps sync.Map
	appFlags     sync.Map
	appMeters    sync.Map
)

func init() {
	vayu.RegisterHardener(func(a *vayu.App, secret string) {
		Harden(a, HardenConfig{Secret: secret})
	})
}

// Wrappers for core-hosted middlewares (sessions/observability live
// with their frameworks in core; these expose them from one place).

func Sessions(a *vayu.App, cfg vayu.SessionConfig, opts ...vayu.SessionOption) vayu.Middleware {
	return a.Sessions(cfg, opts...)
}
func RequestLogger(a *vayu.App, opts ...vayu.RequestLoggerOption) vayu.Middleware {
	return a.RequestLogger(opts...)
}
func Prometheus(a *vayu.App, opts ...vayu.PrometheusMiddlewareOption) vayu.Middleware {
	return a.PrometheusMiddleware(opts...)
}
func SpanTracing(a *vayu.App, opts ...vayu.SpanTracingMiddlewareOption) vayu.Middleware {
	return a.SpanTracingMiddleware(opts...)
}
func Metrics(a *vayu.App, opts ...vayu.MetricsMiddlewareOption) vayu.Middleware {
	return a.MetricsMiddleware(opts...)
}
func Tracing(a *vayu.App, opts ...vayu.TracingMiddlewareOption) vayu.Middleware {
	return a.TracingMiddleware(opts...)
}
func Idempotency(opts ...vayu.IdempotencyOption) vayu.Middleware {
	return vayu.Idempotency(opts...)
}
