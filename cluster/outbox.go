package cluster

import (
	"context"
	"sync"
	"time"
)

// OutboxRecord represents a durable/cluster event pending dispatch.
type OutboxRecord struct {
	ID         string
	Partition  string
	Payload    []byte
	Attempts   int
	Dispatched bool
	CreatedAt  time.Time
}

type OutboxStore interface {
	Enqueue(ctx context.Context, rec OutboxRecord) error
	ClaimPending(ctx context.Context, partition string, limit int) ([]OutboxRecord, error)
	MarkDispatched(ctx context.Context, id string) error
}

type InboxStore interface {
	// SeenOrRecord returns true if id was already seen within ttl; otherwise records it and returns false.
	SeenOrRecord(ctx context.Context, id string, ttl time.Duration) (bool, error)
}

// MemoryOutbox is an in-memory OutboxStore for tests and single-node deployments.
type MemoryOutbox struct {
	mu      sync.Mutex
	records []OutboxRecord
}

func NewMemoryOutbox() *MemoryOutbox { return &MemoryOutbox{} }

func (o *MemoryOutbox) Enqueue(ctx context.Context, rec OutboxRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now()
	}
	o.mu.Lock()
	o.records = append(o.records, rec)
	o.mu.Unlock()
	return nil
}

func (o *MemoryOutbox) ClaimPending(ctx context.Context, partition string, limit int) ([]OutboxRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 32
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []OutboxRecord
	for i := range o.records {
		if o.records[i].Dispatched {
			continue
		}
		if partition != "" && o.records[i].Partition != partition {
			continue
		}
		o.records[i].Attempts++
		out = append(out, o.records[i])
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (o *MemoryOutbox) MarkDispatched(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := range o.records {
		if o.records[i].ID == id {
			o.records[i].Dispatched = true
			return nil
		}
	}
	return nil
}

// MemoryInbox provides bounded idempotency deduplication.
type MemoryInbox struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewMemoryInbox() *MemoryInbox {
	return &MemoryInbox{seen: make(map[string]time.Time)}
}

func (in *MemoryInbox) SeenOrRecord(ctx context.Context, id string, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	now := time.Now()
	if exp, ok := in.seen[id]; ok && now.Before(exp) {
		return true, nil
	}
	if len(in.seen) >= 16384 {
		for k, exp := range in.seen {
			if !now.Before(exp) {
				delete(in.seen, k)
			}
		}
	}
	in.seen[id] = now.Add(ttl)
	return false, nil
}

// PartitionConsumer processes outbox records for a partition only while holding a valid ManagedLease.
type PartitionConsumer struct {
	NodeID    string
	Partition string
	TTL       time.Duration
	Leases    LeaseStore
	Outbox    OutboxStore
	Handler   func(ctx context.Context, rec OutboxRecord) error
}

func (c *PartitionConsumer) RunOnce(ctx context.Context, lease *ManagedLease) (int, error) {
	if _, err := lease.Current(ctx); err != nil {
		return 0, err
	}
	recs, err := c.Outbox.ClaimPending(ctx, c.Partition, 32)
	if err != nil {
		return 0, err
	}
	processed := 0
	for _, r := range recs {
		if _, err := lease.Current(ctx); err != nil {
			return processed, err
		}
		if err := c.Handler(ctx, r); err != nil {
			return processed, err
		}
		if err := c.Outbox.MarkDispatched(ctx, r.ID); err != nil {
			return processed, err
		}
		processed++
	}
	return processed, nil
}
