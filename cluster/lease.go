// Package cluster provides zero-dependency, fenced distributed ownership,
// rendezvous hashing, shard routing, request forwarding, and transactional
// outbox/inbox primitives for multi-node vayu deployments.
package cluster

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

var (
	ErrHeld    = errors.New("cluster: identity owned by another live node")
	ErrFenced  = errors.New("cluster: lease lost, expired, or superseded")
	ErrInvalid = errors.New("cluster: invalid lease request")
)

// Lease represents an authoritative, time-bounded ownership token.
type Lease struct {
	Identity string
	Owner    string
	Fence    uint64
	Expires  time.Time
}

// LeaseStore is the authoritative backing store for distributed leases.
// Production multi-node deployments should back this with a transactional store.
type LeaseStore interface {
	Acquire(ctx context.Context, identity, owner string, ttl time.Duration) (Lease, error)
	Renew(ctx context.Context, lease Lease, ttl time.Duration) (Lease, error)
	Release(ctx context.Context, lease Lease) error
	Current(ctx context.Context, identity string) (Lease, error)
}

// PreferredOwner selects the highest-scoring node for identity using zero-alloc
// FNV-1a 64-bit rendezvous hashing (HRW). It is a deterministic routing hint;
// LeaseStore fencing decides authoritative ownership.
func PreferredOwner(identity string, nodes []string) string {
	best := ""
	var bestScore uint64
	for _, node := range nodes {
		if node == "" {
			continue
		}
		score := rendezvousHash(identity, node)
		if best == "" || score > bestScore || (score == bestScore && node > best) {
			best = node
			bestScore = score
		}
	}
	return best
}

func rendezvousHash(identity, node string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(identity); i++ {
		h ^= uint64(identity[i])
		h *= prime64
	}
	h ^= 0xff
	h *= prime64
	for i := 0; i < len(node); i++ {
		h ^= uint64(node[i])
		h *= prime64
	}
	// Murmur3-style avalanche finalizer for uniform distribution
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}

// Membership returns a deduplicated, sorted list of non-empty node IDs.
func Membership(nodes []string) []string {
	m := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if n != "" {
			m[n] = struct{}{}
		}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MemoryStore is an in-memory LeaseStore for single-node deployments and tests.
type MemoryStore struct {
	mu       sync.Mutex
	leases   map[string]Lease
	counters map[string]uint64
	now      func() time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		leases:   make(map[string]Lease),
		counters: make(map[string]uint64),
		now:      time.Now,
	}
}

func validLeaseReq(identity, owner string, ttl time.Duration) bool {
	return len(identity) > 0 && len(identity) <= 256 &&
		len(owner) > 0 && len(owner) <= 256 &&
		ttl >= time.Second && ttl <= time.Hour
}

func (s *MemoryStore) Acquire(ctx context.Context, identity, owner string, ttl time.Duration) (Lease, error) {
	if err := ctx.Err(); err != nil {
		return Lease{}, err
	}
	if !validLeaseReq(identity, owner, ttl) {
		return Lease{}, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if old, ok := s.leases[identity]; ok && old.Expires.After(now) && old.Owner != owner {
		return Lease{}, ErrHeld
	}
	s.counters[identity]++
	lease := Lease{
		Identity: identity,
		Owner:    owner,
		Fence:    s.counters[identity],
		Expires:  now.Add(ttl),
	}
	s.leases[identity] = lease
	return lease, nil
}

func (s *MemoryStore) Renew(ctx context.Context, lease Lease, ttl time.Duration) (Lease, error) {
	if err := ctx.Err(); err != nil {
		return Lease{}, err
	}
	if !validLeaseReq(lease.Identity, lease.Owner, ttl) || lease.Fence == 0 {
		return Lease{}, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	cur, ok := s.leases[lease.Identity]
	if !ok || cur.Owner != lease.Owner || cur.Fence != lease.Fence || !cur.Expires.After(now) {
		return Lease{}, ErrFenced
	}
	cur.Expires = now.Add(ttl)
	s.leases[lease.Identity] = cur
	return cur, nil
}

func (s *MemoryStore) Release(ctx context.Context, lease Lease) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.leases[lease.Identity]
	if !ok || cur.Owner != lease.Owner || cur.Fence != lease.Fence {
		return ErrFenced
	}
	delete(s.leases, lease.Identity)
	return nil
}

func (s *MemoryStore) Current(ctx context.Context, identity string) (Lease, error) {
	if err := ctx.Err(); err != nil {
		return Lease{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.leases[identity]
	if !ok || !cur.Expires.After(s.now()) {
		return Lease{}, ErrFenced
	}
	return cur, nil
}

// ManagedLease maintains background renewals and fails closed on any renewal error.
type ManagedLease struct {
	store  LeaseStore
	mu     sync.RWMutex
	lease  Lease
	err    error
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func AcquireManaged(ctx context.Context, store LeaseStore, identity, node string, ttl time.Duration) (*ManagedLease, error) {
	if store == nil || ttl < 3*time.Second {
		return nil, ErrInvalid
	}
	lease, err := store.Acquire(ctx, identity, node, ttl)
	if err != nil {
		return nil, err
	}
	inner, cancel := context.WithCancel(context.Background())
	h := &ManagedLease{
		store:  store,
		lease:  lease,
		ctx:    inner,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go h.renewLoop(ttl)
	return h, nil
}

func (h *ManagedLease) renewLoop(ttl time.Duration) {
	defer close(h.done)
	ticker := time.NewTicker(ttl / 3)
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
			rctx, cancel := context.WithTimeout(h.ctx, ttl/3)
			h.mu.RLock()
			before := h.lease
			h.mu.RUnlock()
			next, err := h.store.Renew(rctx, before, ttl)
			cancel()
			if err != nil {
				h.fence(err)
				return
			}
			h.mu.Lock()
			if h.err == nil {
				h.lease = next
			}
			h.mu.Unlock()
		}
	}
}

func (h *ManagedLease) fence(err error) {
	h.mu.Lock()
	if h.err == nil {
		h.err = err
	}
	h.mu.Unlock()
	h.cancel()
}

func (h *ManagedLease) Done() <-chan struct{} { return h.ctx.Done() }
func (h *ManagedLease) Err() error            { h.mu.RLock(); defer h.mu.RUnlock(); return h.err }

func (h *ManagedLease) Lease() Lease {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.lease
}

func (h *ManagedLease) Current(ctx context.Context) (Lease, error) {
	if h.ctx.Err() != nil {
		return Lease{}, ErrFenced
	}
	h.mu.RLock()
	lease := h.lease
	h.mu.RUnlock()
	actual, err := h.store.Current(ctx, lease.Identity)
	if err != nil || actual.Owner != lease.Owner || actual.Fence != lease.Fence || !actual.Expires.After(time.Now()) {
		h.fence(ErrFenced)
		return Lease{}, ErrFenced
	}
	return actual, nil
}

func (h *ManagedLease) Close() error {
	h.once.Do(func() { h.fence(ErrFenced) })
	<-h.done
	h.mu.RLock()
	lease := h.lease
	h.mu.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return h.store.Release(ctx, lease)
}
