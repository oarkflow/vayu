package middlewares

import (
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
)

// ---- SBOM ----

// SBOM returns a CycloneDX-style software bill of materials.
// Vayu has zero dependencies: the SBOM proves it.
func SBOM(a *vayu.App) vayu.Map {
	return vayu.Map{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"metadata": vayu.Map{"component": vayu.Map{
			"type": "application", "name": a.AppName(), "version": vayu.Version,
		}},
		"components": []vayu.Map{
			{"type": "library", "name": "github.com/oarkflow/vayu", "version": vayu.Version},
			{"type": "library", "name": "go", "version": runtime.Version()},
		},
		"dependencies": []vayu.Map{},
		"note":         "zero external dependencies",
	}
}

// ---- Chaos / resilience ----

// Chaos injects latency/errors in staging (fault injection).
func Chaos(latency time.Duration, errorRate float64, opts ...ChaosOption) vayu.Middleware {
	cfg := ChaosConfig{Latency: latency, ErrorRate: errorRate, Message: "chaos injected failure", Status: 503}
	for _, o := range opts {
		o(&cfg)
	}
	latency, errorRate = cfg.Latency, cfg.ErrorRate
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			if latency > 0 {
				time.Sleep(latency)
			}
			if errorRate > 0 && rand.Float64() < errorRate {
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}

// CircuitBreaker opens after failure threshold, half-open after reset.
// Threshold/Reset struct fields, or Middleware(options...) /
// MiddlewareWithConfig for message/status/Skip/Enabled/ErrorHandler.
type CircuitBreaker struct {
	Threshold int
	Reset     time.Duration
	Message   string // default "circuit open"
	Status    int    // default 503
	mu        sync.Mutex
	failures  int
	openUntil time.Time
}

func (cb *CircuitBreaker) Middleware(opts ...CircuitBreakerOption) vayu.Middleware {
	cfg := CircuitBreakerConfig{Threshold: cb.Threshold, Reset: cb.Reset,
		Message: cb.Message, Status: cb.Status}
	for _, o := range opts {
		o(&cfg)
	}
	return cb.MiddlewareWithConfig(cfg)
}

// MiddlewareWithConfig is the config-struct form.
func (cb *CircuitBreaker) MiddlewareWithConfig(cfg CircuitBreakerConfig) vayu.Middleware {
	threshold := cfg.Threshold
	if threshold == 0 {
		threshold = cb.Threshold
	}
	if threshold == 0 {
		threshold = 5
	}
	reset := cfg.Reset
	if reset == 0 {
		reset = cb.Reset
	}
	if reset == 0 {
		reset = 30 * time.Second
	}
	msg := cfg.Message
	if msg == "" {
		msg = "circuit open"
	}
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			cb.mu.Lock()
			if time.Now().Before(cb.openUntil) {
				cb.mu.Unlock()
				return cfg.fail(c, vayu.Err(status, msg))
			}
			cb.mu.Unlock()
			err := next(c)
			cb.mu.Lock()
			if err != nil || c.StatusCode() >= 500 {
				cb.failures++
				if cb.failures >= threshold {
					cb.openUntil = time.Now().Add(reset)
					cb.failures = 0
				}
			} else {
				cb.failures = 0
			}
			cb.mu.Unlock()
			return err
		}
	}
}

// AdaptiveConcurrency: gradient-style auto-tuned limit (no manual tuning).
func AdaptiveConcurrency(initial int, opts ...AdaptiveConcurrencyOption) vayu.Middleware {
	cfg := AdaptiveConcurrencyConfig{Initial: initial, Message: "adaptive limit", Status: 503, FastThreshold: 50 * time.Millisecond, SlowThreshold: 500 * time.Millisecond}
	for _, o := range opts {
		o(&cfg)
	}
	initial = cfg.Initial
	var limit atomic.Int64
	var inflight atomic.Int64
	limit.Store(int64(initial))
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	fast, slow := cfg.FastThreshold, cfg.SlowThreshold
	if fast == 0 {
		fast = 50 * time.Millisecond
	}
	if slow == 0 {
		slow = 500 * time.Millisecond
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			cur := inflight.Add(1)
			defer inflight.Add(-1)
			if cur > limit.Load() {
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
			start := time.Now()
			err := next(c)
			dur := time.Since(start)
			// gradient: fast -> grow, slow -> shrink
			if dur < fast {
				limit.Add(1)
			} else if dur > slow && limit.Load() > 1 {
				limit.Add(-1)
			}
			return err
		}
	}
}

// Coalesce deduplicates concurrent identical GETs (stampede protection).
func Coalesce(opts ...CoalesceOption) vayu.Middleware {
	cfg := CoalesceConfig{Methods: []string{"GET"}}
	for _, o := range opts {
		o(&cfg)
	}
	type call struct {
		done chan struct{}
		body []byte
		ct   string
	}
	var mu sync.Mutex
	inflight := map[string]*call{}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			methodOK := false
			for _, m := range cfg.Methods {
				if c.Method() == m {
					methodOK = true
				}
			}
			if !methodOK || cfg.skipped(c) {
				return next(c)
			}
			key := c.Path()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			mu.Lock()
			if existing, ok := inflight[key]; ok {
				mu.Unlock()
				<-existing.done
				cc := c
				cc.SetContentType(existing.ct)
				cc.SetResponseBody(existing.body)
				return nil
			}
			cl := &call{done: make(chan struct{})}
			inflight[key] = cl
			mu.Unlock()
			err := next(c)
			cl.body = append([]byte{}, c.ResponseBody()...)
			cl.ct = c.ContentType()
			mu.Lock()
			delete(inflight, key)
			mu.Unlock()
			close(cl.done)
			return err
		}
	}
}

// ---- Feature flags ----

type FeatureFlags struct {
	mu    sync.RWMutex
	flags map[string]float64 // rollout percentage 0-100
}

func NewFeatureFlags() *FeatureFlags { return &FeatureFlags{flags: map[string]float64{}} }
func (f *FeatureFlags) Set(name string, rolloutPct float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flags[name] = rolloutPct
}
func (f *FeatureFlags) Enabled(name, userID string) bool {
	f.mu.RLock()
	pct, ok := f.flags[name]
	f.mu.RUnlock()
	if !ok {
		return false
	}
	if pct >= 100 {
		return true
	}
	// deterministic bucket by user+flag
	h := 0
	for _, r := range userID + ":" + name {
		h = h*31 + int(r)
	}
	if h < 0 {
		h = -h
	}
	return float64(h%100) < pct
}

func Flags(a *vayu.App) *FeatureFlags {
	if v, ok := appFlags.Load(a); ok {
		return v.(*FeatureFlags)
	}
	f := NewFeatureFlags()
	appFlags.Store(a, f)
	return f
}

// ---- Metering (SaaS usage) ----

type Meter struct {
	mu    sync.Mutex
	usage map[string]map[string]int64 // tenant -> metric -> count
}

func NewMeter() *Meter { return &Meter{usage: map[string]map[string]int64{}} }
func (m *Meter) Record(tenant, metric string, n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.usage[tenant] == nil {
		m.usage[tenant] = map[string]int64{}
	}
	m.usage[tenant][metric] += n
}
func (m *Meter) Usage(tenant string) map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int64{}
	for k, v := range m.usage[tenant] {
		out[k] = v
	}
	return out
}

func MeterFor(a *vayu.App) *Meter {
	if v, ok := appMeters.Load(a); ok {
		return v.(*Meter)
	}
	m := NewMeter()
	appMeters.Store(a, m)
	return m
}

// MeteringMiddleware records per-tenant requests/bytes. Metric names,
// Skip/Enabled configurable via options ("-" disables a metric).
func MeteringMiddleware(a *vayu.App, tenantFn func(c vayu.Ctx) string, opts ...MeteringOption) vayu.Middleware {
	cfg := MeteringConfig{RequestsMetric: "requests", BytesMetric: "bytes_out"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			err := next(c)
			tenant := ""
			if tenantFn != nil {
				tenant = tenantFn(c)
			}
			if cfg.RequestsMetric != "-" && cfg.RequestsMetric != "" {
				MeterFor(a).Record(tenant, cfg.RequestsMetric, 1)
			}
			if cfg.BytesMetric != "-" && cfg.BytesMetric != "" {
				MeterFor(a).Record(tenant, cfg.BytesMetric, int64(len(c.ResponseBody())))
			}
			return err
		}
	}
}

// ---- Privacy toolkit ----

// RedactPII masks emails/phones/cards in text for logs.
func RedactPII(s string) string {
	var b strings.Builder
	for _, field := range strings.Fields(s) {
		if strings.Contains(field, "@") && strings.Contains(field, ".") {
			parts := strings.SplitN(field, "@", 2)
			if len(parts[0]) > 1 {
				field = parts[0][:1] + "***@" + parts[1]
			}
		}
		digits := 0
		for _, r := range field {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		if digits >= 13 {
			field = "***" + field[len(field)-4:]
		}
		b.WriteString(field + " ")
	}
	return strings.TrimSpace(b.String())
}

var _ = fmt.Sprint
