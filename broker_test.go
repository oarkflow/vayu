package vayu

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuiltinBrokerAndInterchangeableWorker(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	var handled atomic.Int64
	unsub, err := app.Worker(WorkerConfig{
		Name:        "emails",
		Queue:       "email.send",
		Concurrency: 2,
	}, func(_ context.Context, msg BrokerMessage) error {
		handled.Add(1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()

	for i := 0; i < 4; i++ {
		if err := app.Publisher().Publish(context.Background(), "email.send", map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for handled.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if handled.Load() != 4 {
		t.Fatalf("expected 4 handled messages, got %d", handled.Load())
	}
	_ = app.Broker().Stop(context.Background())
}
