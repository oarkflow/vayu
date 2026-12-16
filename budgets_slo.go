package vayu

import (
	"sync"
	"sync/atomic"
	"time"
)

// ---- Hierarchical request budgets ----
type Budget struct {
	Deadline    time.Time
	MaxOutbound int64
	MaxMemory   int64
	outbound    atomic.Int64
	memory      atomic.Int64
	parent      *Budget
}

func NewBudget(timeout time.Duration, maxOutbound, maxMemory int64) *Budget {
	return &Budget{Deadline: time.Now().Add(timeout), MaxOutbound: maxOutbound, MaxMemory: maxMemory}
}
func (b *Budget) Child(timeout time.Duration) *Budget {
	d := time.Now().Add(timeout)
	if d.After(b.Deadline) {
		d = b.Deadline
	}
	return &Budget{Deadline: d, MaxOutbound: b.MaxOutbound, MaxMemory: b.MaxMemory, parent: b}
}
func (b *Budget) ChargeOutbound(n int64) bool {
	if b.parent != nil && !b.parent.ChargeOutbound(n) {
		return false
	}
	if b.MaxOutbound > 0 && b.outbound.Add(n) > b.MaxOutbound {
		return false
	}
	return time.Now().Before(b.Deadline)
}
func (b *Budget) ChargeMemory(n int64) bool {
	if b.MaxMemory > 0 && b.memory.Add(n) > b.MaxMemory {
		return false
	}
	return true
}
func (b *Budget) Remaining() time.Duration { return time.Until(b.Deadline) }

// BudgetMiddleware attaches a per-request budget (Locals "budget").
func BudgetMiddleware(timeout time.Duration, maxOutbound, maxMemory int64) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			c.Locals("budget", NewBudget(timeout, maxOutbound, maxMemory))
			return next(c)
		}
	}
}

// ---- SLO tracker with burn rate ----
type SLOTracker struct {
	mu      sync.Mutex
	Target  float64 // e.g. 0.999
	Latency time.Duration
	total   int64
	errors  int64
	slow    int64
	window  []sloSample
}
type sloSample struct {
	at    time.Time
	error bool
	slow  bool
}

func NewSLOTracker(target float64, latency time.Duration) *SLOTracker {
	return &SLOTracker{Target: target, Latency: latency}
}
func (s *SLOTracker) Record(dur time.Duration, isError bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	slow := s.Latency > 0 && dur > s.Latency
	if isError {
		s.errors++
	}
	if slow {
		s.slow++
	}
	s.window = append(s.window, sloSample{time.Now(), isError, slow})
	cutoff := time.Now().Add(-time.Hour)
	i := 0
	for i < len(s.window) && s.window[i].at.Before(cutoff) {
		i++
	}
	s.window = s.window[i:]
}
func (s *SLOTracker) BurnRate(window time.Duration) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-window)
	var total, bad int64
	for _, w := range s.window {
		if w.at.After(cutoff) {
			total++
			if w.error || w.slow {
				bad++
			}
		}
	}
	if total == 0 || s.Target >= 1 {
		return 0
	}
	return (float64(bad) / float64(total)) / (1 - s.Target)
}
func (s *SLOTracker) Middleware() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			start := time.Now()
			err := next(c)
			s.Record(time.Since(start), err != nil || c.StatusCode() >= 500)
			return err
		}
	}
}
