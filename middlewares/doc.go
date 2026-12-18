// Package middlewares contains all Vayu middlewares, each implemented in its
// own subpackage under middlewares/<name>, and re-exported here for convenience.
//
// Importing this package also enables Config{Hardened:true}.
package middlewares

import (
	"sync"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/harden"
)

var appFlags sync.Map

func init() {
	vayu.RegisterHardener(func(a *vayu.App, secret string) {
		harden.New(a, harden.Config{Secret: secret})
	})
}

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
