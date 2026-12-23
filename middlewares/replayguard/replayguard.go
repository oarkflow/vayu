package replayguard

import (
	"strings"
	"strconv"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

type Config struct {
	NonceHeader     string
	TimestampHeader string
	Window          time.Duration
	MaxEntries      int
	RequireHeaders  bool
	Skip            func(c vayu.Ctx) bool
	Enabled         *bool
}

type Option func(*Config)

func Window(d time.Duration) Option   { return func(c *Config) { c.Window = d } }
func RequireHeaders(req bool) Option  { return func(c *Config) { c.RequireHeaders = req } }
func Enabled(v bool) Option           { return func(c *Config) { c.Enabled = &v } }

// ReplayGuard rejects duplicate request nonces or stale timestamps within Window.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{
		NonceHeader:     "X-Nonce",
		TimestampHeader: "X-Timestamp",
		Window:          5 * time.Minute,
		MaxEntries:      10000,
		RequireHeaders:  true,
	}
	for _, o := range opts {
		o(&cfg)
	}
	var mu sync.Mutex
	seen := make(map[string]time.Time, 256)

	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			nonce := c.Get(cfg.NonceHeader)
			tsRaw := c.Get(cfg.TimestampHeader)
			if nonce == "" || tsRaw == "" {
				if !cfg.RequireHeaders {
					return next(c)
				}
				return vayu.Err(400, "missing replay protection headers")
			}
			tsUnix, err := strconv.ParseInt(tsRaw, 10, 64)
			if err != nil {
				return vayu.Err(400, "invalid timestamp header")
			}
			now := time.Now()
			reqTime := time.Unix(tsUnix, 0)
			diff := now.Sub(reqTime)
			if diff < -cfg.Window || diff > cfg.Window {
				return vayu.Err(401, "request timestamp outside allowed window")
			}
			mu.Lock()
			if exp, dup := seen[nonce]; dup && now.Before(exp) {
				mu.Unlock()
				return vayu.Err(409, "replayed nonce detected")
			}
			if len(seen) >= cfg.MaxEntries {
				for k, exp := range seen {
					if !now.Before(exp) || len(seen) >= cfg.MaxEntries {
						delete(seen, k)
						if len(seen) < cfg.MaxEntries/2 {
							break
						}
					}
				}
			}
			seen[strings.Clone(nonce)] = now.Add(cfg.Window)
			mu.Unlock()
			return next(c)
		}
	}
}
