package slowloris

import (
	"time"

	"github.com/oarkflow/vayu"
)

// New records a per-request deadline in locals under "slowloris_deadline"
// for handlers that want to bound slow body reads themselves.
//
// It does NOT defend against slow-header attacks: by the time middleware
// runs, the headers have already been read. Header trickling is bounded
// by the server itself via Config.ReadHeaderTimeout (default 10s).
func New(maxHeaderTime time.Duration) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			c.Locals("slowloris_deadline", time.Now().Add(maxHeaderTime))
			return next(c)
		}
	}
}
