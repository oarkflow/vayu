package slowloris

import (
	"time"

	"github.com/oarkflow/vayu"
)

// Slowloris sets a header deadline marker in locals.
func New(maxHeaderTime time.Duration) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			c.Locals("slowloris_deadline", time.Now().Add(maxHeaderTime))
			return next(c)
		}
	}
}
