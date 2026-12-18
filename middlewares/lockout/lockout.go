package lockout

import (
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// Lockout tracks failed login attempts and temporarily locks keys.
type Lockout struct {
	MaxAttempts int
	Window      time.Duration
	LockFor     time.Duration
	mu          sync.Mutex
	attempts    map[string][]time.Time
	lockedUntil map[string]time.Time
}

func New(max int, window, lockFor time.Duration) *Lockout {
	return &Lockout{
		MaxAttempts: max,
		Window:      window,
		LockFor:     lockFor,
		attempts:    map[string][]time.Time{},
		lockedUntil: map[string]time.Time{},
	}
}

func (l *Lockout) Check(key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.lockedUntil[key]; ok && time.Now().Before(until) {
		return vayu.Err(429, "account locked, try later")
	}
	return nil
}

func (l *Lockout) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var recent []time.Time
	for _, t := range l.attempts[key] {
		if now.Sub(t) < l.Window {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	l.attempts[key] = recent
	if len(recent) >= l.MaxAttempts {
		l.lockedUntil[key] = now.Add(l.LockFor)
		l.attempts[key] = nil
	}
}

func (l *Lockout) Success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
	delete(l.lockedUntil, key)
}
