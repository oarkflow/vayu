package slidingwindow

import (
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// SlidingWindowLimit enforces a true sliding window rate limit per IP.
func New(limit int, window time.Duration) vayu.Middleware {
	var mu sync.Mutex
	hits := map[string][]time.Time{}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			mu.Lock()
			now := time.Now()
			key := c.RemoteIP()
			var kept []time.Time
			for _, t := range hits[key] {
				if now.Sub(t) < window {
					kept = append(kept, t)
				}
			}
			kept = append(kept, now)
			hits[strings.Clone(key)] = kept
			over := len(kept) > limit
			mu.Unlock()
			if over {
				return vayu.Err(429, "rate limit exceeded")
			}
			return next(c)
		}
	}
}
