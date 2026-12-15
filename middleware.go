package vayu

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"github.com/sujit/vayu/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// Logger logs method, path, status, duration.
func Logger(w ...io.Writer) Middleware {
	out := io.Writer(log.Writer())
	if len(w) > 0 {
		out = w[0]
	}
	var mu sync.Mutex
	return func(next Handler) Handler {
		return func(c Ctx) error {
			cc := c.(*ctx)
			start := time.Now()
			err := next(c)
			mu.Lock()
			fmt.Fprintf(out, "%s %s %s %d %s\n", time.Now().Format(time.RFC3339),
				cc.method, cc.path, cc.status, time.Since(start).Round(time.Microsecond))
			mu.Unlock()
			return err
		}
	}
}

// Recover recovers handler panics into 500 errors.
func Recover() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = Err(500, fmt.Sprintf("panic: %v", r))
				}
			}()
			return next(c)
		}
	}
}

// CORS adds permissive-by-default CORS headers and answers preflight.
func CORS(origins ...string) Middleware {
	allow := "*"
	if len(origins) > 0 {
		allow = strings.Join(origins, ", ")
	}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			cc := c.(*ctx)
			c.Set("Access-Control-Allow-Origin", allow)
			c.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS, QUERY, EXCHANGE")
			c.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Api-Key, X-Request-Id")
			if cc.method == "OPTIONS" && c.Get("Access-Control-Request-Method") != "" {
				c.Status(204)
				return nil
			}
			return next(c)
		}
	}
}

// RequestID sets/propagates X-Request-Id.
func RequestID() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			id := c.Get("X-Request-Id")
			if id == "" {
				var b [16]byte
				_, _ = rand.Read(b[:])
				id = hex.EncodeToString(b[:])
			}
			c.Locals("request_id", id)
			c.Set("X-Request-Id", id)
			return next(c)
		}
	}
}

// SecureHeaders sets common security headers.
func SecureHeaders() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			c.Set("X-Content-Type-Options", "nosniff")
			c.Set("X-Frame-Options", "SAMEORIGIN")
			c.Set("Referrer-Policy", "no-referrer")
			c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			return next(c)
		}
	}
}

// Compress gzips buffered responses when the client accepts it.
func Compress(minBytes ...int) Middleware {
	min := 1024
	if len(minBytes) > 0 {
		min = minBytes[0]
	}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			cc := c.(*ctx)
			if err := next(c); err != nil {
				return err
			}
			cc.materializeBody()
			if cc.streaming || len(cc.respBody) < min ||
				!strings.Contains(c.Get("Accept-Encoding"), "gzip") ||
				cc.respHeader["Content-Encoding"] != nil {
				return nil
			}
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write(cc.respBody)
			_ = gz.Close()
			cc.respBody = buf.Bytes()
			c.Set("Content-Encoding", "gzip")
			c.Append("Vary", "Accept-Encoding")
			return nil
		}
	}
}

// RateLimit is a per-IP token-bucket limiter (limit per window).
func RateLimit(limit int, window time.Duration) Middleware {
	type bucket struct {
		tokens float64
		last   time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}
	rate := float64(limit) / window.Seconds()
	return func(next Handler) Handler {
		return func(c Ctx) error {
			cc := c.(*ctx)
			key := cc.remoteIP
			if key == "" {
				key = "unknown"
			}
			now := time.Now()
			mu.Lock()
			b := buckets[key]
			if b == nil {
				b = &bucket{tokens: float64(limit), last: now}
				buckets[key] = b
			}
			b.tokens += now.Sub(b.last).Seconds() * rate
			if b.tokens > float64(limit) {
				b.tokens = float64(limit)
			}
			b.last = now
			allowed := b.tokens >= 1
			if allowed {
				b.tokens--
			}
			mu.Unlock()
			if !allowed {
				c.Set("Retry-After", fmt.Sprint(int(window.Seconds())))
				return Err(429, "rate limit exceeded")
			}
			return next(c)
		}
	}
}

// AuthBearer requires "Authorization: Bearer <token>" for one of tokens,
// or use AuthFunc for custom validation.
func AuthBearer(tokens ...string) Middleware {
	return AuthFunc(func(c Ctx) bool {
		got := strings.TrimPrefix(c.Get("Authorization"), "Bearer ")
		for _, t := range tokens {
			if subtle.ConstantTimeCompare([]byte(got), []byte(t)) == 1 {
				return true
			}
		}
		return false
	})
}

// AuthAPIKey requires X-Api-Key header.
func AuthAPIKey(keys ...string) Middleware {
	return AuthFunc(func(c Ctx) bool {
		got := c.Get("X-Api-Key")
		for _, k := range keys {
			if subtle.ConstantTimeCompare([]byte(got), []byte(k)) == 1 {
				return true
			}
		}
		return false
	})
}

// AuthFunc requires validate(c) to return true.
func AuthFunc(validate func(c Ctx) bool) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if !validate(c) {
				c.Set("WWW-Authenticate", "Bearer")
				return Err(401, "unauthorized")
			}
			return next(c)
		}
	}
}

// Timeout bounds handler execution via context cancellation. Handlers
// should observe c.Context().Done().
func Timeout(d time.Duration) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			cc := c.(*ctx)
			ctx, cancel := context.WithTimeout(cc.reqCtx, d)
			defer cancel()
			cc.reqCtx = ctx
			done := make(chan error, 1)
			go func() { done <- next(c) }()
			select {
			case err := <-done:
				return err
			case <-ctx.Done():
				return Err(http.StatusGatewayTimeout, "handler timeout")
			}
		}
	}
}

// CacheControl sets a Cache-Control header.
func CacheControl(v string) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			c.Set("Cache-Control", v)
			return next(c)
		}
	}
}
