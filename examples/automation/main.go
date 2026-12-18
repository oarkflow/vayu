// Automation example: complete workflow (Flow), background job queue
// (Publish/Consume), cron + interval + event triggers, durable journal,
// encrypted credentials, web UI, and visual editor at /admin/ui.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/logger"
	mwrecover "github.com/oarkflow/vayu/middlewares/recover"
)

type automationState struct {
	mu         sync.Mutex
	jobs       []vayu.Map
	events     []vayu.Map
	heartbeats atomic.Int64
}

func (s *automationState) addJob(entry vayu.Map) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs = append(s.jobs, entry)
	if len(s.jobs) > 20 {
		s.jobs = s.jobs[len(s.jobs)-20:]
	}
}

func (s *automationState) addEvent(entry vayu.Map) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, entry)
	if len(s.events) > 20 {
		s.events = s.events[len(s.events)-20:]
	}
}

func (s *automationState) snapshot() vayu.Map {
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs := append([]vayu.Map(nil), s.jobs...)
	events := append([]vayu.Map(nil), s.events...)
	return vayu.Map{
		"jobs":       jobs,
		"events":     events,
		"heartbeats": s.heartbeats.Load(),
	}
}

func newAutomationApp() (*vayu.App, *automationState) {
	app := vayu.New(vayu.Config{AppName: "automation", Cells: -1})
	app.Use(logger.New(), mwrecover.New(mwrecover.StackTrace(true)))

	dataDir := "./data"
	pass := os.Getenv("VAYU_CRED_PASSPHRASE")
	if pass == "" {
		pass = vayu.RandomToken()
		if tmp, err := os.MkdirTemp("", "vayu-automation-*"); err == nil {
			dataDir = tmp
		}
		log.Printf("VAYU_CRED_PASSPHRASE not set; using ephemeral demo passphrase and dir %s", dataDir)
	}
	if err := app.EnableJournal(dataDir); err != nil {
		log.Fatal(err)
	}
	if err := app.OpenCredentialStore(filepath.Join(dataDir, "credentials.json"), pass); err != nil {
		log.Fatal(err)
	}
	_ = app.SetCredential("demo-api", "sk-demo-secret")

	_, thisFile, _, _ := runtime.Caller(0)
	baseDir := filepath.Dir(thisFile)
	if err := app.Views(filepath.Join(baseDir, "views"), "layout"); err != nil {
		log.Fatal(err)
	}
	app.Static("/assets", filepath.Join(baseDir, "public"))

	state := &automationState{}

	// 1. Background queue consumer (Publish/Consume)
	app.Consume("fulfillment", func(c vayu.Ctx) error {
		payload := c.Var("data")
		state.addJob(vayu.Map{
			"queue": "fulfillment",
			"data":  payload,
			"at":    time.Now().Format(time.RFC3339),
		})
		return nil
	})

	// 2. Event listeners (Emit/OnEvent)
	app.OnEvent("order.completed", func(c vayu.Ctx) error {
		state.addEvent(vayu.Map{
			"event": "order.completed",
			"data":  c.Var("data"),
			"at":    time.Now().Format(time.RFC3339),
		})
		return nil
	})
	app.OnEvent("report.ready", func(c vayu.Ctx) error {
		state.addEvent(vayu.Map{
			"event": "report.ready",
			"data":  c.Var("data"),
			"at":    time.Now().Format(time.RFC3339),
		})
		return nil
	})

	// 3. Multi-step HTTP-bound workflow (app.Flow -> Then -> If -> Publish -> Emit)
	app.Flow("order-pipeline").
		Then(
			vayu.Named("validate", func(c vayu.Ctx) error {
				var req struct {
					Customer string  `json:"customer"`
					Amount   float64 `json:"amount"`
				}
				if err := c.BindJSON(&req); err != nil {
					return vayu.Err(400, "invalid JSON")
				}
				if req.Customer == "" || req.Amount <= 0 {
					return vayu.Err(400, "customer and positive amount required")
				}
				c.Var("customer", req.Customer)
				c.Var("amount", req.Amount)
				c.Var("vip", req.Amount >= 100)
				return nil
			}),
		).
		If("{{ $json.amount >= 100 }}",
			func(c vayu.Ctx) error {
				c.Var("tier", "vip-priority")
				return nil
			},
			func(c vayu.Ctx) error {
				c.Var("tier", "standard")
				return nil
			},
		).
		Then(
			vayu.Named("enqueue-and-emit", func(c vayu.Ctx) error {
				order := vayu.Map{
					"customer": c.Var("customer"),
					"amount":   c.Var("amount"),
					"tier":     c.Var("tier"),
				}
				app.Publish("fulfillment", order)
				app.Emit("order.completed", order)
				return c.JSON(vayu.Map{"status": "processed", "order": order})
			}),
		).
		On("POST", "/api/orders")

	// 4. Cron + interval triggers
	_ = app.Schedule("morning-report", "0 9 * * 1-5", func(c vayu.Ctx) error {
		app.Emit("report.ready", vayu.Map{"source": "cron", "at": time.Now().Format(time.RFC3339)})
		return nil
	})
	app.Every("heartbeat", 30*time.Second, func(c vayu.Ctx) error {
		state.heartbeats.Add(1)
		return nil
	})

	// 5. Direct queue & event HTTP endpoints + UI routes
	app.Post("/api/jobs", func(c vayu.Ctx) error {
		data := c.JSONData()
		app.Publish("fulfillment", data)
		return c.JSON(vayu.Map{"queued": true, "data": data})
	})
	app.Post("/api/events/report", func(c vayu.Ctx) error {
		app.Emit("report.ready", vayu.Map{"source": "manual", "at": time.Now().Format(time.RFC3339)})
		return c.JSON(vayu.Map{"emitted": "report.ready"})
	})
	app.Get("/api/state", func(c vayu.Ctx) error {
		return c.JSON(state.snapshot())
	})
	app.Get("/", func(c vayu.Ctx) error {
		return c.Render("index", vayu.Map{"Title": "Vayu Automation Hub"})
	})

	app.MountAdmin("/admin") // visual editor at /admin/ui
	return app, state
}

func main() {
	app, _ := newAutomationApp()
	go func() {
		if err := app.Listen(":8086"); err != nil {
			log.Printf("listen: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = app.Shutdown(ctx)
}
