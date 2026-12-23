package slowlog

import (
	"strings"
	"time"

	"github.com/oarkflow/vayu"
)

// SlowLog invokes logFn when request processing exceeds threshold.
func New(threshold time.Duration, logFn func(method, path string, dur time.Duration)) vayu.Middleware {
	if threshold <= 0 {
		threshold = 250 * time.Millisecond
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			start := time.Now()
			err := next(c)
			if dur := time.Since(start); dur >= threshold && logFn != nil {
				logFn(c.Method(), strings.Map(func(r rune) rune {
					if r < 0x20 || r == 0x7f {
						return '?'
					}
					return r
				}, c.Path()), dur)
			}
			return err
		}
	}
}
