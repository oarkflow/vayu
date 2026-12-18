package backpressure

import "github.com/oarkflow/vayu"

// Backpressure rejects requests with 503 when queue depth is exceeded.
func New(maxQueue int) vayu.Middleware {
	sem := make(chan struct{}, maxQueue)
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				return next(c)
			default:
				c.Set("Retry-After", "1")
				return vayu.Err(503, "backpressure: queue full")
			}
		}
	}
}
