// webhooks: production-style webhook server AND client in one app.
//
// Receiver (/hooks/inbound):
//   - 1 MiB body cap, per-IP rate limit
//   - HMAC "sha256=" over "<timestamp>.<body>" with a 5 minute window
//     (vayu.VerifyWebhookPayload, constant time)
//   - idempotency: X-Webhook-ID is remembered, duplicates are acked
//     200 without being processed twice
//   - fast ack: verified events are queued (202) and processed by a
//     background worker; a full queue answers 503 so the sender retries
//
// Sender (/api/subscriptions, /api/events):
//   - subscriber URLs are validated (https only, no private/loopback
//     addresses unless -allow-private) before they are stored
//   - delivery via vayu.WebhookDispatcher: signed, retried with
//     exponential backoff on 5xx/429/network errors, dead-lettered on
//     other 4xx or exhausted retries, drained on graceful shutdown
//
// Run with -allow-private so the demo can deliver to itself on loopback.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw"
)

const addr = "127.0.0.1:8089"

var (
	allowPrivate = flag.Bool("allow-private", false, "allow subscriber URLs that resolve to private/loopback addresses (demo only)")
	secret       = flag.String("secret", "whsec_demo_change_me", "shared signing secret")
)

// ---- idempotency ----------------------------------------------------

// seenSet remembers event IDs for ttl. Swap for Redis/SQL SETNX in a
// multi-instance deployment.
type seenSet struct {
	mu  sync.Mutex
	ids map[string]time.Time
	ttl time.Duration
}

func (s *seenSet) firstTime(id string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.ids {
		if now.After(exp) {
			delete(s.ids, k)
		}
	}
	if _, dup := s.ids[id]; dup {
		return false
	}
	s.ids[id] = now.Add(s.ttl)
	return true
}

// forget lets a failed enqueue be retried by the sender.
func (s *seenSet) forget(id string) { s.mu.Lock(); delete(s.ids, id); s.mu.Unlock() }

// ---- subscriptions / delivery log -------------------------------------

type subscription struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Secret string `json:"-"`
	Events string `json:"events"` // comma list or "*"
}

type delivery struct {
	EventID  string `json:"event_id"`
	URL      string `json:"url"`
	Status   string `json:"status"` // delivered | dead
	Attempts int    `json:"attempts"`
	Error    string `json:"error,omitempty"`
}

type registry struct {
	mu   sync.Mutex
	subs []subscription
	log  []delivery
}

func (r *registry) add(s subscription) { r.mu.Lock(); r.subs = append(r.subs, s); r.mu.Unlock() }
func (r *registry) match(ev string) []subscription {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []subscription
	for _, s := range r.subs {
		if s.Events == "*" || s.Events == "" {
			out = append(out, s)
			continue
		}
		for _, e := range strings.Split(s.Events, ",") {
			if strings.TrimSpace(e) == ev {
				out = append(out, s)
				break
			}
		}
	}
	return out
}
func (r *registry) record(d delivery) {
	r.mu.Lock()
	r.log = append(r.log, d)
	if len(r.log) > 500 {
		r.log = r.log[len(r.log)-500:]
	}
	r.mu.Unlock()
}
func (r *registry) snapshot() ([]subscription, []delivery) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]subscription(nil), r.subs...), append([]delivery(nil), r.log...)
}

// validateTarget blocks SSRF: https only (http allowed with -allow-private),
// and every resolved address must be public.
func validateTarget(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid url")
	}
	if u.Scheme != "https" && !(*allowPrivate && u.Scheme == "http") {
		return fmt.Errorf("url must be https")
	}
	if u.User != nil {
		return fmt.Errorf("credentials in url not allowed")
	}
	if *allowPrivate {
		return nil
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("host does not resolve")
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("address %s is not public", ip)
		}
	}
	return nil
}

func main() {
	flag.Parse()

	reg := &registry{}
	seen := &seenSet{ids: map[string]time.Time{}, ttl: 24 * time.Hour}
	var processed, duplicates atomic.Int64
	inbox := make(chan []byte, 256)

	// ---- sender: dispatcher ----
	disp := vayu.NewWebhookDispatcher(vayu.WebhookDispatcherConfig{
		Workers:     4,
		QueueSize:   1024,
		MaxRetries:  4,
		BaseBackoff: 200 * time.Millisecond,
		Timeout:     5 * time.Second,
		OnDelivered: func(ev vayu.WebhookEvent, status, attempts int) {
			reg.record(delivery{EventID: ev.ID, URL: ev.URL, Status: "delivered", Attempts: attempts})
		},
		OnDeadLetter: func(ev vayu.WebhookEvent, err error, attempts int) {
			reg.record(delivery{EventID: ev.ID, URL: ev.URL, Status: "dead", Attempts: attempts, Error: err.Error()})
			log.Printf("webhook dead-letter id=%s url=%s attempts=%d err=%v", ev.ID, ev.URL, attempts, err)
		},
	})

	app := vayu.New(vayu.Config{
		AppName:        "webhooks",
		MaxBodyBytes:   1 << 20,
		HandlerTimeout: 10 * time.Second,
	})
	disp.AttachToApp(app) // drain queued deliveries on graceful shutdown
	app.Use(mw.Recover(), mw.RequestID())

	// ---- receiver: background processor ----
	go func() {
		for body := range inbox {
			processed.Add(1)
			log.Printf("processed webhook (%d bytes)", len(body))
		}
	}()

	hooks := app.Group("/hooks")
	hooks.Use(mw.PerIPRateLimit(300, time.Minute))
	hooks.Post("/inbound", func(c vayu.Ctx) error {
		id := c.Get("X-Webhook-ID")
		if id == "" || len(id) > 128 {
			return vayu.Err(400, "missing or invalid X-Webhook-ID")
		}
		if err := vayu.VerifyWebhookPayload(*secret, c.Get("X-Webhook-Timestamp"),
			c.Body(), c.Get("X-Webhook-Signature"), 5*time.Minute); err != nil {
			return vayu.Err(401, "webhook verification failed")
		}
		// Only record the ID after the signature verified, so unauthenticated
		// callers cannot burn IDs.
		if !seen.firstTime(id) {
			duplicates.Add(1)
			return c.JSON(vayu.Map{"status": "duplicate", "id": id})
		}
		body := append([]byte(nil), c.Body()...)
		select {
		case inbox <- body:
			c.Status(202)
			return c.JSON(vayu.Map{"status": "accepted", "id": id})
		default:
			seen.forget(id)
			c.Set("Retry-After", "5")
			return vayu.Err(503, "busy, retry later")
		}
	})

	// Test receivers for the sender's retry/dead-letter paths.
	var flaky sync.Map // event id -> failures so far
	hooks.Post("/flaky", func(c vayu.Ctx) error {
		id := c.Get("X-Webhook-ID")
		n, _ := flaky.LoadOrStore(id, new(atomic.Int32))
		if n.(*atomic.Int32).Add(1) <= 2 {
			return vayu.Err(503, "temporarily unavailable")
		}
		return c.JSON(vayu.Map{"status": "ok after retries"})
	})
	hooks.Post("/reject", func(c vayu.Ctx) error { return vayu.Err(400, "permanent rejection") })

	hooks.Get("/stats", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"processed": processed.Load(), "duplicates": duplicates.Load()})
	})

	// ---- sender API ----
	api := app.Group("/api")
	api.Post("/subscriptions", func(c vayu.Ctx) error {
		var in struct {
			URL    string `json:"url"`
			Secret string `json:"secret"`
			Events string `json:"events"`
		}
		if err := c.BindJSON(&in); err != nil {
			return err
		}
		if err := validateTarget(in.URL); err != nil {
			return vayu.Err(422, "subscription rejected: "+err.Error())
		}
		if len(in.Secret) < 16 {
			return vayu.Err(422, "secret must be at least 16 characters")
		}
		s := subscription{ID: fmt.Sprintf("sub_%d", time.Now().UnixNano()), URL: in.URL, Secret: in.Secret, Events: in.Events}
		reg.add(s)
		c.Status(201)
		return c.JSON(s)
	})
	api.Post("/events", func(c vayu.Ctx) error {
		var in struct {
			Event   string `json:"event"`
			Payload any    `json:"payload"`
		}
		if err := c.BindJSON(&in); err != nil {
			return err
		}
		if in.Event == "" {
			return vayu.Err(422, "event is required")
		}
		targets := reg.match(in.Event)
		queued := 0
		for _, s := range targets {
			err := disp.Enqueue(vayu.WebhookEvent{
				Event: in.Event, URL: s.URL, Secret: s.Secret,
				Payload: vayu.Map{"event": in.Event, "data": in.Payload, "created": time.Now().Unix()},
			})
			if err != nil {
				return vayu.Err(503, err.Error())
			}
			queued++
		}
		c.Status(202)
		return c.JSON(vayu.Map{"queued": queued})
	})
	api.Get("/deliveries", func(c vayu.Ctx) error {
		subs, dl := reg.snapshot()
		return c.JSON(vayu.Map{"subscriptions": subs, "deliveries": dl})
	})

	app.OnCleanup("inbox", func(ctx context.Context) error { close(inbox); return nil })

	log.Println("listening on", addr, "(allow-private:", *allowPrivate, ")")
	log.Fatal(app.Listen(addr))
}
