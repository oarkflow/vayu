package tenantlimit

import (
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// TenantLimit enforces a per-tenant rate limit.
func New(limit int, window time.Duration, tenantFn func(c vayu.Ctx) string) vayu.Middleware {
	var mu sync.Mutex
	counts := map[string]int{}
	resets := map[string]time.Time{}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			t := tenantFn(c)
			mu.Lock()
			if time.Now().After(resets[t]) {
				if _, ok := resets[t]; !ok {
					t = strings.Clone(t)
				}
				counts[t] = 0
				resets[t] = time.Now().Add(window)
			}
			counts[t]++
			over := counts[t] > limit
			mu.Unlock()
			if over {
				return vayu.Err(429, "tenant rate limit exceeded")
			}
			return next(c)
		}
	}
}
