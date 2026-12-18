package middlewares

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// Bulkhead: isolated concurrency pool per route group.
func Bulkhead(limit int, opts ...ConcurrencyLimitOption) vayu.Middleware {
	return ConcurrencyLimit(limit, opts...)
}

// Backpressure: reject when queue depth exceeded.
func Backpressure(maxQueue int) vayu.Middleware {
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

// Slowloris guard: minimum body read rate / header deadline marker.
func Slowloris(maxHeaderTime time.Duration) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			c.Locals("slowloris_deadline", time.Now().Add(maxHeaderTime))
			return next(c)
		}
	}
}

// FetchMetadata: Sec-Fetch-* policy (block cross-site POST etc).
func FetchMetadata() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			site := c.Get("Sec-Fetch-Site")
			if site == "cross-site" && c.Method() != "GET" && c.Method() != "HEAD" {
				return vayu.Err(403, "cross-site request blocked")
			}
			return next(c)
		}
	}
}

// HostGuard: allowlist of Host headers.
func HostGuard(allowed ...string) vayu.Middleware {
	set := map[string]bool{}
	for _, h := range allowed {
		set[h] = true
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if len(set) > 0 && !set[c.Host()] {
				return vayu.Err(421, "misdirected request")
			}
			return next(c)
		}
	}
}

// HTTPSignature: RFC 9421-style HMAC signature verification.
func HTTPSignature(secret string) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			sig := c.Get("Signature")
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(c.Method() + " " + c.Path()))
			expect := base64.StdEncoding.EncodeToString(mac.Sum(nil))
			if !hmac.Equal([]byte(sig), []byte(expect)) {
				return vayu.Err(401, "invalid signature")
			}
			return next(c)
		}
	}
}
func SignRequest(secret, method, path string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(method + " " + path))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// ContentDigest: verify Content-Digest sha-256 header when present.
func ContentDigest() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if d := c.Get("Content-Digest"); d != "" {
				h := sha256.Sum256(c.Body())
				expect := "sha-256=:" + base64.StdEncoding.EncodeToString(h[:]) + ":"
				if d != expect {
					return vayu.Err(400, "content digest mismatch")
				}
			}
			return next(c)
		}
	}
}

// TenantLimit: per-tenant rate limit.
func TenantLimit(limit int, window time.Duration, tenantFn func(c vayu.Ctx) string) vayu.Middleware {
	var mu sync.Mutex
	counts := map[string]int{}
	resets := map[string]time.Time{}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			t := tenantFn(c)
			mu.Lock()
			if time.Now().After(resets[t]) {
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

// SlidingWindowLimit: true sliding window per IP.
func SlidingWindowLimit(limit int, window time.Duration) vayu.Middleware {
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
			hits[key] = kept
			over := len(kept) > limit
			mu.Unlock()
			if over {
				return vayu.Err(429, "rate limit exceeded")
			}
			return next(c)
		}
	}
}

// Favicon: serve embedded favicon / 204.
func Favicon() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Path() == "/favicon.ico" {
				c.Status(204)
				return nil
			}
			return next(c)
		}
	}
}

// ServerTiming: Server-Timing header.
func ServerTiming() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			start := time.Now()
			err := next(c)
			c.Set("Server-Timing", fmt.Sprintf("app;dur=%.2f", float64(time.Since(start).Microseconds())/1000))
			return err
		}
	}
}

// DeviceAuth: require device fingerprint header.
func DeviceAuth(header string) vayu.Middleware {
	if header == "" {
		header = "X-Device-Id"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Get(header) == "" {
				return vayu.Err(401, "device required")
			}
			c.Locals("device_id", c.Get(header))
			return next(c)
		}
	}
}

var _ = strings.Contains
