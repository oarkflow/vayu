package cluster

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
)

func TestLeaseFencingAndManagedLease(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	l1, err := store.Acquire(ctx, "shard-1", "node-a", 3*time.Second)
	if err != nil || l1.Fence != 1 {
		t.Fatalf("acquire l1: %+v, err=%v", l1, err)
	}
	if _, err := store.Acquire(ctx, "shard-1", "node-b", 3*time.Second); err != ErrHeld {
		t.Fatalf("expected ErrHeld, got %v", err)
	}
	if err := store.Release(ctx, l1); err != nil {
		t.Fatalf("release l1: %v", err)
	}
	l2, err := store.Acquire(ctx, "shard-1", "node-b", 3*time.Second)
	if err != nil || l2.Fence != 2 {
		t.Fatalf("acquire l2 expected Fence=2, got %+v, err=%v", l2, err)
	}
	if _, err := store.Renew(ctx, l1, 3*time.Second); err != ErrFenced {
		t.Fatalf("expected stale l1 renew to fail with ErrFenced, got %v", err)
	}

	ml, err := AcquireManaged(ctx, store, "shard-2", "node-a", 3*time.Second)
	if err != nil {
		t.Fatalf("AcquireManaged: %v", err)
	}
	if cur, err := ml.Current(ctx); err != nil || cur.Owner != "node-a" {
		t.Fatalf("ManagedLease.Current: %+v, err=%v", cur, err)
	}
	if err := ml.Close(); err != nil {
		t.Fatalf("ManagedLease.Close: %v", err)
	}
}

func TestRouterForwarderOutboxInbox(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	table := NewOwnerTable(10 * time.Second)
	table.Register("node-a", "http://127.0.0.1:8081")
	table.Register("node-b", "http://127.0.0.1:8082")

	if _, err := store.Acquire(ctx, "tenant-42", "node-b", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	router := NewRouter("node-a", table, store)
	dec, err := router.Resolve(ctx, "tenant-42")
	if err != nil || dec.IsLocal || dec.Owner.ID != "node-b" || !dec.HasLease || dec.Fence != 1 {
		t.Fatalf("unexpected route decision: %+v, err=%v", dec, err)
	}

	// Forwarder test against httptest server
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderHop) != "1" || r.Header.Get(HeaderFence) != "7" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("X-Remote", "yes")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("forwarded-ok"))
	}))
	defer remote.Close()

	fwd := NewForwarder(2 * time.Second)
	app := vayu.New()
	app.Get("/items", func(c vayu.Ctx) error {
		return fwd.Forward(c, remote.URL, 7)
	})
	req, _ := http.NewRequest("GET", "/items", nil)
	resp := app.Test(req)
	if resp.Status != 200 || resp.String() != "forwarded-ok" {
		t.Fatalf("Forwarder expected 200 forwarded-ok, got %d %q", resp.Status, resp.String())
	}

	// Outbox + Inbox + PartitionConsumer
	outbox := NewMemoryOutbox()
	inbox := NewMemoryInbox()
	_ = outbox.Enqueue(ctx, OutboxRecord{ID: "evt-1", Partition: "p0", Payload: []byte("hello")})
	ml, err := AcquireManaged(ctx, store, "p0", "node-a", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ml.Close()

	var handled int
	consumer := &PartitionConsumer{
		NodeID:    "node-a",
		Partition: "p0",
		Leases:    store,
		Outbox:    outbox,
		Handler: func(ctx context.Context, rec OutboxRecord) error {
			dup, err := inbox.SeenOrRecord(ctx, rec.ID, time.Minute)
			if err != nil || dup {
				return err
			}
			handled++
			return nil
		},
	}
	n, err := consumer.RunOnce(ctx, ml)
	if err != nil || n != 1 || handled != 1 {
		t.Fatalf("consumer.RunOnce: n=%d handled=%d err=%v", n, handled, err)
	}
}

var sinkOwner string

func BenchmarkPreferredOwner(b *testing.B) {
	nodes := []string{"node-1", "node-2", "node-3", "node-4", "node-5"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sinkOwner = PreferredOwner("tenant-12345", nodes)
	}
}
