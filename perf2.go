package vayu

import (
	"os"
	"strings"
	"sync"
	"time"
)

// ConcurrencyLimit bounds concurrent handler executions (worker pool
// semaphore); excess requests get 503.
func ConcurrencyLimit(n int) Middleware {
	sem := make(chan struct{}, n)
	return func(next Handler) Handler {
		return func(c Ctx) error {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				return next(c)
			default:
				return Err(503, "server busy")
			}
		}
	}
}

// PerIPRateLimit limits requests per IP per window.
func PerIPRateLimit(limit int, window time.Duration) Middleware {
	type bucket struct {
		count int
		reset time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			mu.Lock()
			b := buckets[c.RemoteIP()]
			if b == nil || time.Now().After(b.reset) {
				b = &bucket{reset: time.Now().Add(window)}
				buckets[c.RemoteIP()] = b
			}
			b.count++
			over := b.count > limit
			mu.Unlock()
			if over {
				c.Set("Retry-After", "1")
				return Err(429, "rate limit exceeded")
			}
			return next(c)
		}
	}
}

// StaticPrecompressed serves .gz/.br variants when Accept-Encoding
// allows and the precompressed file exists, else falls back to Static.
func (a *App) StaticPrecompressed(prefix, dir string) {
	prefix = "/" + strings.Trim(prefix, "/")
	a.Get(prefix+"/*wildcard", func(c Ctx) error {
		rel := c.Params("wildcard")
		accept := c.Get("Accept-Encoding")
		for _, enc := range []struct{ name, ext string }{{"br", ".br"}, {"gzip", ".gz"}} {
			if strings.Contains(accept, enc.name) {
				path := dir + "/" + rel + enc.ext
				if data, err := os.ReadFile(path); err == nil {
					cc := c.(*ctx)
					cc.Set("Content-Encoding", enc.name)
					cc.Set("Vary", "Accept-Encoding")
					cc.respBody = data
					return nil
				}
			}
		}
		return c.SendFile(dir + "/" + rel)
	})
}

// Workflow versioning: definitions carry Version; running executions
// record it. ValidateWorkflowSchema checks required input fields.
func ValidateWorkflowInput(def *WorkflowDef, input Map) error {
	for _, field := range def.RequiredInputs {
		if _, ok := input[field]; !ok {
			return Err(422, "missing workflow input: "+field)
		}
	}
	return nil
}
