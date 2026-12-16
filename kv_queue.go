package vayu

import (
	"sync"
	"time"
)

// ---- Clustered KV abstraction with CAS (memory impl; plugin for distributed) ----
type ClusterKV interface {
	Get(key string) (any, bool)
	Set(key string, v any, ttl time.Duration)
	CAS(key string, old, new any) bool
	Mutate(key string, fn func(cur any) any) any
	Delete(key string)
}
type MemoryKV struct {
	mu sync.Mutex
	m  map[string]kvEntry
}
type kvEntry struct {
	v   any
	exp time.Time
}

func NewMemoryKV() *MemoryKV { return &MemoryKV{m: map[string]kvEntry{}} }
func (k *MemoryKV) Get(key string) (any, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.m[key]
	if !ok || (!e.exp.IsZero() && time.Now().After(e.exp)) {
		return nil, false
	}
	return e.v, true
}
func (k *MemoryKV) Set(key string, v any, ttl time.Duration) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	k.m[key] = kvEntry{v, exp}
}
func (k *MemoryKV) CAS(key string, old, new any) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	cur, ok := k.m[key]
	if !ok || cur.v != old {
		return false
	}
	k.m[key] = kvEntry{new, cur.exp}
	return true
}
func (k *MemoryKV) Mutate(key string, fn func(cur any) any) any {
	k.mu.Lock()
	defer k.mu.Unlock()
	cur := k.m[key]
	nv := fn(cur.v)
	k.m[key] = kvEntry{nv, cur.exp}
	return nv
}
func (k *MemoryKV) Delete(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.m, key)
}

// ---- Durable queue + outbox/inbox + DLQ (file-backed via Store) ----
type QueueMessage struct {
	ID       string
	Topic    string
	Payload  []byte
	Attempts int
	At       time.Time
}
type DurableQueue struct {
	mu      sync.Mutex
	pending []QueueMessage
	dlq     []QueueMessage
	seen    map[string]bool // inbox dedup
}

func NewDurableQueue() *DurableQueue { return &DurableQueue{seen: map[string]bool{}} }
func (q *DurableQueue) Enqueue(topic string, payload []byte) QueueMessage {
	q.mu.Lock()
	defer q.mu.Unlock()
	m := QueueMessage{ID: RandomToken(), Topic: topic, Payload: payload, At: time.Now()}
	q.pending = append(q.pending, m)
	return m
}
func (q *DurableQueue) Process(maxAttempts int, fn func(QueueMessage) error) int {
	q.mu.Lock()
	msgs := q.pending
	q.pending = nil
	q.mu.Unlock()
	done := 0
	for _, m := range msgs {
		if q.seen[m.ID] {
			continue
		}
		if err := fn(m); err != nil {
			m.Attempts++
			q.mu.Lock()
			if m.Attempts >= maxAttempts {
				q.dlq = append(q.dlq, m)
			} else {
				q.pending = append(q.pending, m)
			}
			q.mu.Unlock()
			continue
		}
		q.mu.Lock()
		q.seen[m.ID] = true
		q.mu.Unlock()
		done++
	}
	return done
}
func (q *DurableQueue) DLQ() []QueueMessage {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]QueueMessage{}, q.dlq...)
}
func (q *DurableQueue) Pending() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}
