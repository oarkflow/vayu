package bulkhead

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/concurrencylimit"
)

// Bulkhead creates an isolated concurrency pool per route group.
func New(limit int, opts ...concurrencylimit.Option) vayu.Middleware {
	return concurrencylimit.New(limit, opts...)
}
