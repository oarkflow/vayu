package main

import (
	"context"
	"fmt"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/cluster"
)

func main() {
	ctx := context.Background()
	leases := cluster.NewMemoryStore()
	table := cluster.NewOwnerTable(15 * time.Second)
	table.Register("node-1", "http://127.0.0.1:8081")
	table.Register("node-2", "http://127.0.0.1:8082")

	router := cluster.NewRouter("node-1", table, leases)
	fwd := cluster.NewForwarder(3 * time.Second)

	// Acquire a fenced lease for shard "orders-p0"
	ml, err := cluster.AcquireManaged(ctx, leases, "orders-p0", "node-1", 5*time.Second)
	if err != nil {
		panic(err)
	}
	defer ml.Close()

	// Transactional outbox + inbox deduplication
	outbox := cluster.NewMemoryOutbox()
	inbox := cluster.NewMemoryInbox()
	_ = outbox.Enqueue(ctx, cluster.OutboxRecord{
		ID:        "evt-1",
		Partition: "orders-p0",
		Payload:   []byte(`{"order_id":"ord_1"}`),
	})

	consumer := &cluster.PartitionConsumer{
		NodeID:    "node-1",
		Partition: "orders-p0",
		Leases:    leases,
		Outbox:    outbox,
		Handler: func(ctx context.Context, rec cluster.OutboxRecord) error {
			dup, err := inbox.SeenOrRecord(ctx, rec.ID, time.Minute)
			if err != nil || dup {
				return err
			}
			fmt.Printf("processed %s on partition %s: %s\n", rec.ID, rec.Partition, rec.Payload)
			return nil
		},
	}
	_, _ = consumer.RunOnce(ctx, ml)

	app := vayu.New()
	app.Get("/shards/:id", func(c vayu.Ctx) error {
		dec, err := router.Resolve(c.Context(), c.Params("id"))
		if err != nil {
			return vayu.NewError("unavailable", err.Error())
		}
		if !dec.IsLocal {
			return fwd.Forward(c, dec.Owner.BaseURL, dec.Fence)
		}
		return c.JSON(vayu.Map{
			"owner": dec.Owner.ID,
			"local": true,
			"fence": dec.Fence,
		})
	})

	fmt.Println("cluster example wired; preferred owner for tenant-42:", cluster.PreferredOwner("tenant-42", table.LiveIDs()))
}
