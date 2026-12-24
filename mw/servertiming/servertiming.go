package servertiming

import (
	"fmt"
	"time"

	"github.com/oarkflow/vayu"
)

// ServerTiming sets the Server-Timing response header.
func New() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			start := time.Now()
			err := next(c)
			c.Set("Server-Timing", fmt.Sprintf("app;dur=%.2f", float64(time.Since(start).Microseconds())/1000))
			return err
		}
	}
}
