package middlewares

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
)

// ---- LoadShed ----

type LoadShedConfig struct {
	MaxInFlight   int64
	MaxGoroutines int
	MaxHeapBytes  uint64
	RetryAfter    string
	Skip          func(c vayu.Ctx) bool
	ErrorHandler  func(c vayu.Ctx, err error) error
	Enabled       *bool
}

type LoadShedOption func(*LoadShedConfig)

func LoadShedMaxInFlight(n int64) LoadShedOption {
	return func(c *LoadShedConfig) { c.MaxInFlight = n }
}
func LoadShedMaxGoroutines(n int) LoadShedOption {
	return func(c *LoadShedConfig) { c.MaxGoroutines = n }
}
func LoadShedMaxHeapBytes(b uint64) LoadShedOption {
	return func(c *LoadShedConfig) { c.MaxHeapBytes = b }
}
func LoadShedSkip(fn func(c vayu.Ctx) bool) LoadShedOption {
	return func(c *LoadShedConfig) { c.Skip = fn }
}
func LoadShedEnabled(v bool) LoadShedOption { return func(c *LoadShedConfig) { c.Enabled = &v } }

// LoadShed rejects requests with 503 when inflight, goroutine, or heap thresholds are exceeded.
func LoadShed(opts ...LoadShedOption) vayu.Middleware {
	cfg := LoadShedConfig{RetryAfter: "1"}
	for _, o := range opts {
		o(&cfg)
	}
	var inflight atomic.Int64
	var lastMemCheck atomic.Int64
	var cachedHeap atomic.Uint64

	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			cur := inflight.Add(1)
			defer inflight.Add(-1)

			shed := false
			if cfg.MaxInFlight > 0 && cur > cfg.MaxInFlight {
				shed = true
			} else if cfg.MaxGoroutines > 0 && runtime.NumGoroutine() > cfg.MaxGoroutines {
				shed = true
			} else if cfg.MaxHeapBytes > 0 {
				now := time.Now().UnixNano()
				prev := lastMemCheck.Load()
				if now-prev > int64(200*time.Millisecond) && lastMemCheck.CompareAndSwap(prev, now) {
					var ms runtime.MemStats
					runtime.ReadMemStats(&ms)
					cachedHeap.Store(ms.HeapAlloc)
				}
				if cachedHeap.Load() > cfg.MaxHeapBytes {
					shed = true
				}
			}
			if shed {
				if cfg.RetryAfter != "" {
					c.Set("Retry-After", cfg.RetryAfter)
				}
				err := vayu.Err(503, "server overloaded: load shed")
				if cfg.ErrorHandler != nil {
					return cfg.ErrorHandler(c, err)
				}
				return err
			}
			return next(c)
		}
	}
}

// ---- RetryBudget ----

type RetryBudgetConfig struct {
	RetryHeader  string
	Ratio        float64 // allowed retries per normal request (e.g. 0.2 = 20%)
	MinPerSecond int64   // minimum retry tokens granted per second
	MaxTokens    int64
	Skip         func(c vayu.Ctx) bool
	Enabled      *bool
}

type RetryBudgetOption func(*RetryBudgetConfig)

func RetryBudgetHeader(h string) RetryBudgetOption {
	return func(c *RetryBudgetConfig) { c.RetryHeader = h }
}
func RetryBudgetRatio(r float64) RetryBudgetOption {
	return func(c *RetryBudgetConfig) { c.Ratio = r }
}
func RetryBudgetEnabled(v bool) RetryBudgetOption {
	return func(c *RetryBudgetConfig) { c.Enabled = &v }
}

// RetryBudget limits incoming retry storms using a request-funded token bucket.
func RetryBudget(opts ...RetryBudgetOption) vayu.Middleware {
	cfg := RetryBudgetConfig{
		RetryHeader:  "X-Retry-Attempt",
		Ratio:        0.2,
		MinPerSecond: 10,
		MaxTokens:    1000,
	}
	for _, o := range opts {
		o(&cfg)
	}
	var mu sync.Mutex
	tokens := float64(cfg.MinPerSecond)
	lastRefill := time.Now()

	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			isRetry := c.Get(cfg.RetryHeader) != ""
			mu.Lock()
			now := time.Now()
			if elapsed := now.Sub(lastRefill).Seconds(); elapsed > 0 {
				tokens += elapsed * float64(cfg.MinPerSecond)
				lastRefill = now
			}
			if !isRetry {
				tokens += cfg.Ratio
				if tokens > float64(cfg.MaxTokens) {
					tokens = float64(cfg.MaxTokens)
				}
				mu.Unlock()
				return next(c)
			}
			if tokens < 1.0 {
				mu.Unlock()
				c.Set("Retry-After", "1")
				return vayu.Err(429, "retry budget exhausted")
			}
			tokens -= 1.0
			mu.Unlock()
			return next(c)
		}
	}
}

// ---- ReplayGuard ----

type ReplayGuardConfig struct {
	NonceHeader     string
	TimestampHeader string
	Window          time.Duration
	MaxEntries      int
	RequireHeaders  bool
	Skip            func(c vayu.Ctx) bool
	Enabled         *bool
}

type ReplayGuardOption func(*ReplayGuardConfig)

func ReplayGuardWindow(d time.Duration) ReplayGuardOption {
	return func(c *ReplayGuardConfig) { c.Window = d }
}
func ReplayGuardRequireHeaders(req bool) ReplayGuardOption {
	return func(c *ReplayGuardConfig) { c.RequireHeaders = req }
}
func ReplayGuardEnabled(v bool) ReplayGuardOption {
	return func(c *ReplayGuardConfig) { c.Enabled = &v }
}

// ReplayGuard rejects duplicate request nonces or stale timestamps within Window.
func ReplayGuard(opts ...ReplayGuardOption) vayu.Middleware {
	cfg := ReplayGuardConfig{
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
			seen[nonce] = now.Add(cfg.Window)
			mu.Unlock()
			return next(c)
		}
	}
}

// ---- IPReputation ----

type IPReputationStore struct {
	mu           sync.Mutex
	scores       map[string]ipRepEntry
	banThreshold int
	banDuration  time.Duration
}

type ipRepEntry struct {
	score       int
	bannedUntil time.Time
	updated     time.Time
}

func NewIPReputationStore(banThreshold int, banDuration time.Duration) *IPReputationStore {
	if banThreshold <= 0 {
		banThreshold = 10
	}
	if banDuration <= 0 {
		banDuration = 15 * time.Minute
	}
	return &IPReputationStore{
		scores:       make(map[string]ipRepEntry),
		banThreshold: banThreshold,
		banDuration:  banDuration,
	}
}

func (s *IPReputationStore) RecordStrike(ip string, weight int) {
	if weight <= 0 {
		weight = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	e := s.scores[ip]
	e.score += weight
	e.updated = now
	if e.score >= s.banThreshold {
		e.bannedUntil = now.Add(s.banDuration)
	}
	s.scores[ip] = e
}

func (s *IPReputationStore) IsBanned(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.scores[ip]
	if !ok {
		return false
	}
	if !e.bannedUntil.IsZero() && time.Now().Before(e.bannedUntil) {
		return true
	}
	return false
}

func (s *IPReputationStore) Clear(ip string) {
	s.mu.Lock()
	delete(s.scores, ip)
	s.mu.Unlock()
}

// IPReputation blocks requests from banned IPs and records strikes on 401/403/429 responses.
func IPReputation(store *IPReputationStore) vayu.Middleware {
	if store == nil {
		store = NewIPReputationStore(10, 15*time.Minute)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			ip := c.IP()
			if store.IsBanned(ip) {
				return vayu.Err(403, "ip temporarily banned")
			}
			err := next(c)
			if err != nil {
				store.RecordStrike(ip, 1)
			}
			return err
		}
	}
}

// ---- EarlyData (TLS 1.3 0-RTT guard) ----

// EarlyData rejects unsafe HTTP methods carrying `Early-Data: 1` with 425 Too Early.
func EarlyData() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Get("Early-Data") == "1" {
				switch c.Method() {
				case "GET", "HEAD", "OPTIONS":
				default:
					return vayu.Err(425, "too early for 0-RTT unsafe method")
				}
			}
			return next(c)
		}
	}
}

// ---- Conditional (ETag / If-None-Match) ----

// Conditional evaluates If-None-Match against response ETag headers and returns 304 when matched.
func Conditional() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if err := next(c); err != nil {
				return err
			}
			if c.Method() != "GET" && c.Method() != "HEAD" {
				return nil
			}
			c.CheckETag()
			return nil
		}
	}
}

// ---- SlowLog ----

// SlowLog invokes logFn when request processing exceeds threshold.
func SlowLog(threshold time.Duration, logFn func(method, path string, dur time.Duration)) vayu.Middleware {
	if threshold <= 0 {
		threshold = 250 * time.Millisecond
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			start := time.Now()
			err := next(c)
			if dur := time.Since(start); dur >= threshold && logFn != nil {
				logFn(c.Method(), c.Path(), dur)
			}
			return err
		}
	}
}

// ---- CorrelationID ----

// CorrelationID propagates X-Correlation-ID or generates a new random ID.
func CorrelationID(header ...string) vayu.Middleware {
	hdr := "X-Correlation-ID"
	if len(header) > 0 && header[0] != "" {
		hdr = header[0]
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			id := c.Get(hdr)
			if id == "" {
				var b [16]byte
				_, _ = rand.Read(b[:])
				id = hex.EncodeToString(b[:])
			}
			c.Locals("correlation_id", id)
			c.Set(hdr, id)
			return next(c)
		}
	}
}

// ---- Pprof ----

// MountPprof registers runtime/pprof inspection endpoints under prefix (default "/debug/pprof").
func MountPprof(a *vayu.App, prefix ...string) *vayu.App {
	pfx := "/debug/pprof"
	if len(prefix) > 0 && prefix[0] != "" {
		pfx = strings.TrimRight(prefix[0], "/")
	}
	a.Get(pfx+"/", func(c vayu.Ctx) error {
		var sb strings.Builder
		sb.WriteString("profiles:\n")
		for _, p := range pprof.Profiles() {
			sb.WriteString(fmt.Sprintf("%s: %d\n", p.Name(), p.Count()))
		}
		sb.WriteString(fmt.Sprintf("goroutines: %d\n", runtime.NumGoroutine()))
		return c.SendString(sb.String())
	})
	a.Get(pfx+"/cmdline", func(c vayu.Ctx) error {
		return c.SendString(strings.Join(os.Args, "\x00"))
	})
	a.Get(pfx+"/:name", func(c vayu.Ctx) error {
		name := c.Params("name")
		p := pprof.Lookup(name)
		if p == nil {
			return vayu.Err(404, "unknown pprof profile: "+name)
		}
		debug := 1
		if q := c.Query("debug"); q != "" {
			if v, err := strconv.Atoi(q); err == nil {
				debug = v
			}
		}
		var buf bytes.Buffer
		if err := p.WriteTo(&buf, debug); err != nil {
			return err
		}
		c.Set("Content-Type", "text/plain; charset=utf-8")
		return c.SendString(buf.String())
	})
	return a
}
