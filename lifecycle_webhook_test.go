package vayu

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGracefulShutdownDrainsInFlightAndLifecycle(t *testing.T) {
	var mu sync.Mutex
	var events []string
	record := func(e string) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	entered := make(chan struct{})
	app := New(Config{DisableSignals: true, ShutdownGrace: 5 * time.Second}).
		OnStartup(func(*App) { record("startup") }).
		OnReady(func(*App) { record("ready") }).
		OnShutdown(func(*App) { record("shutdown_start") }).
		OnShutdownComplete(func(*App) { record("shutdown_complete") })

	app.Get("/slow", func(c Ctx) error {
		close(entered)
		time.Sleep(250 * time.Millisecond) // > old 150ms cutoff
		return c.SendString("drained-ok")
	})

	base := startTestApp(t, app)
	app.fireStartup()
	for _, fn := range app.hooks.OnReady {
		fn(app)
	}

	var respStatus int
	var respBody string
	var reqErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := http.Get(base + "/slow")
		if err != nil {
			reqErr = err
			return
		}
		defer resp.Body.Close()
		respStatus = resp.StatusCode
		var buf [64]byte
		n, _ := resp.Body.Read(buf[:])
		respBody = string(buf[:n])
	}()

	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := app.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown err: %v", err)
	}
	// Idempotent second call
	if err := app.Shutdown(ctx); err != nil {
		t.Fatalf("second Shutdown err: %v", err)
	}

	wg.Wait()
	if reqErr != nil || respStatus != 200 || respBody != "drained-ok" {
		t.Fatalf("in-flight request failed during graceful shutdown: err=%v status=%d body=%q", reqErr, respStatus, respBody)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"startup", "ready", "shutdown_start", "shutdown_complete"}
	if len(events) != len(want) {
		t.Fatalf("lifecycle events = %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("lifecycle events[%d] = %q, want %q (all=%v)", i, events[i], want[i], events)
		}
	}
}

func TestWebhookDispatcherRetrySignAndDrain(t *testing.T) {
	var attempts atomic.Int32
	var verified atomic.Bool
	secret := "whsec_test_secret"

	receiver := New(Config{DisableSignals: true})
	receiver.Post("/hook", func(c Ctx) error {
		n := attempts.Add(1)
		if err := VerifyWebhookPayload(secret, c.Get("X-Webhook-Timestamp"), c.Body(), c.Get("X-Webhook-Signature"), time.Minute); err != nil {
			return Err(401, err.Error())
		}
		if n == 1 {
			return Err(503, "temporary error")
		}
		verified.Store(true)
		return c.JSON(Map{"ok": true})
	})
	base := startTestApp(t, receiver)

	delivered := make(chan int, 1)
	disp := NewWebhookDispatcher(WebhookDispatcherConfig{
		// Loopback receiver: explicit AllowPrivate opt-in (Kavach
		// webhook default denies private targets).
		Egress:      &EgressPolicy{AllowPrivate: true},
		Workers:     2,
		MaxRetries:  2,
		BaseBackoff: 15 * time.Millisecond,
		OnDelivered: func(ev WebhookEvent, status int, attempt int) {
			delivered <- attempt
		},
	})
	senderApp := New(Config{DisableSignals: true})
	disp.AttachToApp(senderApp)

	err := disp.Enqueue(WebhookEvent{
		Event:   "order.created",
		URL:     base + "/hook",
		Secret:  secret,
		Payload: Map{"id": 42},
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Shutdown senderApp -> drains WebhookDispatcher cleanly
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := senderApp.Shutdown(ctx); err != nil {
		t.Fatalf("senderApp.Shutdown: %v", err)
	}

	select {
	case att := <-delivered:
		if att != 2 || !verified.Load() {
			t.Fatalf("expected delivery on attempt 2 with verified sig, got attempt=%d verified=%v", att, verified.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for webhook delivery")
	}
}
