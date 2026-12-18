package cluster

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

var ErrNoNodes = errors.New("cluster: no live nodes registered")

// NodeInfo describes a cluster member and its HTTP base URL.
type NodeInfo struct {
	ID       string
	BaseURL  string
	LastSeen time.Time
}

// OwnerTable tracks live cluster nodes with TTL expiration.
type OwnerTable struct {
	mu      sync.RWMutex
	nodes   map[string]NodeInfo
	nodeTTL time.Duration
	now     func() time.Time
}

func NewOwnerTable(nodeTTL time.Duration) *OwnerTable {
	if nodeTTL <= 0 {
		nodeTTL = 15 * time.Second
	}
	return &OwnerTable{
		nodes:   make(map[string]NodeInfo),
		nodeTTL: nodeTTL,
		now:     time.Now,
	}
}

func (t *OwnerTable) Register(id, baseURL string) {
	if id == "" {
		return
	}
	t.mu.Lock()
	t.nodes[id] = NodeInfo{ID: id, BaseURL: baseURL, LastSeen: t.now()}
	t.mu.Unlock()
}

func (t *OwnerTable) Heartbeat(id string) {
	t.mu.Lock()
	if n, ok := t.nodes[id]; ok {
		n.LastSeen = t.now()
		t.nodes[id] = n
	}
	t.mu.Unlock()
}

func (t *OwnerTable) Remove(id string) {
	t.mu.Lock()
	delete(t.nodes, id)
	t.mu.Unlock()
}

func (t *OwnerTable) LiveIDs() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	now := t.now()
	ids := make([]string, 0, len(t.nodes))
	for id, n := range t.nodes {
		if now.Sub(n.LastSeen) <= t.nodeTTL {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (t *OwnerTable) Lookup(id string) (NodeInfo, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	n, ok := t.nodes[id]
	if !ok || t.now().Sub(n.LastSeen) > t.nodeTTL {
		return NodeInfo{}, false
	}
	return n, true
}

// Router resolves whether an identity is owned locally or by a remote node.
type Router struct {
	selfID string
	table  *OwnerTable
	leases LeaseStore
}

func NewRouter(selfID string, table *OwnerTable, leases LeaseStore) *Router {
	return &Router{selfID: selfID, table: table, leases: leases}
}

type RouteDecision struct {
	Owner    NodeInfo
	IsLocal  bool
	HasLease bool
	Fence    uint64
}

func (r *Router) Resolve(ctx context.Context, identity string) (RouteDecision, error) {
	if r.leases != nil {
		if lease, err := r.leases.Current(ctx, identity); err == nil {
			if info, ok := r.table.Lookup(lease.Owner); ok {
				return RouteDecision{
					Owner:    info,
					IsLocal:  lease.Owner == r.selfID,
					HasLease: true,
					Fence:    lease.Fence,
				}, nil
			}
		}
	}
	live := r.table.LiveIDs()
	if len(live) == 0 {
		return RouteDecision{}, ErrNoNodes
	}
	ownerID := PreferredOwner(identity, live)
	info, ok := r.table.Lookup(ownerID)
	if !ok {
		return RouteDecision{}, ErrNoNodes
	}
	return RouteDecision{
		Owner:   info,
		IsLocal: ownerID == r.selfID,
	}, nil
}
