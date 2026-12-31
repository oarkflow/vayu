package vayu

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu/json"
)

// WebhookEvent represents an outbound webhook delivery job.
type WebhookEvent struct {
	ID      string
	Event   string
	URL     string
	Secret  string
	Payload any
	Headers map[string]string
}

// WebhookDispatcherConfig configures reliable async webhook delivery.
type WebhookDispatcherConfig struct {
	Workers      int           // default 4
	QueueSize    int           // default 1024
	MaxRetries   int           // default 3
	BaseBackoff  time.Duration // default 100ms
	Timeout      time.Duration // default 5s
	OnDelivered  func(ev WebhookEvent, status int, attempts int)
	OnDeadLetter func(ev WebhookEvent, err error, attempts int)
	// Egress is the Kavach policy for delivery. Nil = zero policy:
	// private/loopback/metadata targets denied (webhook URLs are
	// commonly user-registered). Set AllowPrivate explicitly for
	// trusted internal receivers. Redirects are never followed, so
	// the signed payload cannot be bounced to another origin.
	Egress *EgressPolicy
}

// WebhookDispatcher delivers signed outbound webhooks with retries, backoff,
// dead-letter handling, and graceful shutdown draining.
type WebhookDispatcher struct {
	cfg    WebhookDispatcherConfig
	queue  chan WebhookEvent
	wg     sync.WaitGroup
	closed atomic.Bool
	mu     sync.Mutex
}

// NewWebhookDispatcher creates and starts a WebhookDispatcher.
func NewWebhookDispatcher(cfg WebhookDispatcherConfig) *WebhookDispatcher {
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 1024
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 100 * time.Millisecond
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	d := &WebhookDispatcher{
		cfg:   cfg,
		queue: make(chan WebhookEvent, cfg.QueueSize),
	}
	for i := 0; i < cfg.Workers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
	return d
}

// AttachToApp registers graceful drain of the dispatcher on App.Shutdown.
func (d *WebhookDispatcher) AttachToApp(app *App) *WebhookDispatcher {
	app.OnCleanup("webhook-dispatcher", func(ctx context.Context) error {
		return d.Shutdown(ctx)
	})
	return d
}

// Enqueue queues an event for asynchronous signed delivery.
func (d *WebhookDispatcher) Enqueue(ev WebhookEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Load() {
		return errors.New("vayu: webhook dispatcher is closed")
	}
	if ev.ID == "" {
		var b [12]byte
		_, _ = rand.Read(b[:])
		ev.ID = "wh_" + hex.EncodeToString(b[:])
	}
	select {
	case d.queue <- ev:
		return nil
	default:
		return errors.New("vayu: webhook queue full")
	}
}

// Shutdown stops accepting new events and waits for queued webhooks to finish up to ctx.
func (d *WebhookDispatcher) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	if !d.closed.Swap(true) {
		close(d.queue)
	}
	d.mu.Unlock()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *WebhookDispatcher) worker() {
	defer d.wg.Done()
	for ev := range d.queue {
		d.deliver(ev)
	}
}

func (d *WebhookDispatcher) deliver(ev WebhookEvent) {
	var body []byte
	switch p := ev.Payload.(type) {
	case []byte:
		body = p
	case string:
		body = []byte(p)
	default:
		var err error
		body, err = json.Marshal(p)
		if err != nil {
			if d.cfg.OnDeadLetter != nil {
				d.cfg.OnDeadLetter(ev, err, 0)
			}
			return
		}
	}

	var lastErr error
	for attempt := 1; attempt <= d.cfg.MaxRetries+1; attempt++ {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		hdrs := map[string][]string{
			"Content-Type":        {"application/json"},
			"X-Webhook-ID":        {ev.ID},
			"X-Webhook-Event":     {ev.Event},
			"X-Webhook-Timestamp": {ts},
		}
		if ev.Secret != "" {
			hdrs["X-Webhook-Signature"] = []string{SignWebhookPayload(ev.Secret, ts, body)}
		}
		for k, v := range ev.Headers {
			hdrs[k] = []string{v}
		}
		policy := EgressPolicy{MaxBytes: 1 << 20}
		if d.cfg.Egress != nil {
			policy = *d.cfg.Egress
		}
		resp, err := SendRawHTTPWithPolicy(context.Background(), policy, "POST", ev.URL, hdrs, body, d.cfg.Timeout, nil)
		if err == nil && resp.Status >= 200 && resp.Status < 300 {
			if d.cfg.OnDelivered != nil {
				d.cfg.OnDelivered(ev, resp.Status, attempt)
			}
			return
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = errors.New("webhook status " + strconv.Itoa(resp.Status))
			if resp.Status >= 400 && resp.Status < 500 && resp.Status != 429 {
				// Non-retryable 4xx
				if d.cfg.OnDeadLetter != nil {
					d.cfg.OnDeadLetter(ev, lastErr, attempt)
				}
				return
			}
		}
		if attempt <= d.cfg.MaxRetries {
			backoff := d.cfg.BaseBackoff * time.Duration(1<<(attempt-1))
			time.Sleep(backoff)
		}
	}
	if d.cfg.OnDeadLetter != nil {
		d.cfg.OnDeadLetter(ev, lastErr, d.cfg.MaxRetries+1)
	}
}

// SignWebhookPayload computes "sha256=<hex>" over "<ts>.<body>".
func SignWebhookPayload(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookPayload validates "sha256=<hex>" and optional timestamp tolerance.
func VerifyWebhookPayload(secret, timestamp string, body []byte, signature string, tolerance time.Duration) error {
	if timestamp == "" || signature == "" {
		return errors.New("missing webhook signature or timestamp")
	}
	if tolerance > 0 {
		ts, err := strconv.ParseInt(timestamp, 10, 64)
		if err != nil {
			return errors.New("invalid webhook timestamp")
		}
		diff := time.Since(time.Unix(ts, 0))
		if diff < -tolerance || diff > tolerance {
			return errors.New("webhook timestamp outside tolerance")
		}
	}
	expected := SignWebhookPayload(secret, timestamp, body)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(signature)), []byte(expected)) != 1 {
		return errors.New("invalid webhook signature")
	}
	return nil
}
