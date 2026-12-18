package ipreputation

import (
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

type Store struct {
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

func NewStore(banThreshold int, banDuration time.Duration) *Store {
	if banThreshold <= 0 {
		banThreshold = 10
	}
	if banDuration <= 0 {
		banDuration = 15 * time.Minute
	}
	return &Store{
		scores:       make(map[string]ipRepEntry),
		banThreshold: banThreshold,
		banDuration:  banDuration,
	}
}

func (s *Store) RecordStrike(ip string, weight int) {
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

func (s *Store) IsBanned(ip string) bool {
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

func (s *Store) Clear(ip string) {
	s.mu.Lock()
	delete(s.scores, ip)
	s.mu.Unlock()
}

// IPReputation blocks requests from banned IPs and records strikes on errors.
func New(store *Store) vayu.Middleware {
	if store == nil {
		store = NewStore(10, 15*time.Minute)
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
