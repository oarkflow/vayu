package dedup

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// RequestDedup suppresses duplicate requests within ttl using X-Idempotency-Key or request_hash.
func New(ttl time.Duration) vayu.Middleware {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	var mu sync.Mutex
	seen := make(map[string]time.Time, 256)

	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			key := c.Get("X-Idempotency-Key")
			if key == "" {
				if h, ok := c.Locals("request_hash").(string); ok {
					key = h
				}
			}
			if key == "" {
				sum := sha256.Sum256(append([]byte(c.Method()+":"+c.Path()+":"), c.Body()...))
				key = hex.EncodeToString(sum[:])
			}
			now := time.Now()
			mu.Lock()
			if exp, dup := seen[key]; dup && now.Before(exp) {
				mu.Unlock()
				return vayu.Err(409, "duplicate request suppressed")
			}
			if len(seen) >= 16384 {
				for k, exp := range seen {
					if !now.Before(exp) {
						delete(seen, k)
					}
				}
			}
			seen[strings.Clone(key)] = now.Add(ttl)
			mu.Unlock()
			return next(c)
		}
	}
}
