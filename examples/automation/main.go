// Automation example: complete workflow (Flow), background job queue
// (Publish/Consume), cron + interval + event triggers, durable journal,
// encrypted credentials, web UI, and visual editor at /admin/ui.
package main

import (
	"context"
	"embed"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/oarkflow/rules"
	"github.com/oarkflow/rules/pkg/storage"
	oarktpl "github.com/oarkflow/template"
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
	"github.com/oarkflow/vayu/middlewares/logger"
	mwrecover "github.com/oarkflow/vayu/middlewares/recover"
)

//go:embed workflows/*.bcl
var workflowFS embed.FS

// assetVersion busts browser caches of /assets/* whenever the server restarts.
var assetVersion = strconv.FormatInt(time.Now().Unix(), 36)

type automationState struct {
	mu         sync.Mutex
	jobs       []vayu.Map
	events     []vayu.Map
	actions    []vayu.Map
	heartbeats atomic.Int64
	baseURL    string
}

func (s *automationState) setBaseURL(u string) {
	s.mu.Lock()
	s.baseURL = u
	s.mu.Unlock()
}

func (s *automationState) getBaseURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.baseURL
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

func (s *automationState) addAction(entry vayu.Map) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions = append(s.actions, entry)
	if len(s.actions) > 20 {
		s.actions = s.actions[len(s.actions)-20:]
	}
}

func (s *automationState) snapshot() vayu.Map {
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs := append([]vayu.Map(nil), s.jobs...)
	events := append([]vayu.Map(nil), s.events...)
	actions := append([]vayu.Map(nil), s.actions...)
	return vayu.Map{
		"jobs":       jobs,
		"events":     events,
		"actions":    actions,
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
	splEngine := oarktpl.NewSPL(filepath.Join(baseDir, "views"), ".html").Config(oarktpl.SPLConfig{
		Directory:  filepath.Join(baseDir, "views"),
		Extension:  ".html",
		SecureMode: false,
		Globals: map[string]any{
			"appName": "Vayu Automation Hub",
			"version": assetVersion,
		},
	})
	app.SetTemplateEngine(splEngine).Layout("layout")
	app.Static("/assets", filepath.Join(baseDir, "public"))
	app.SetTCPGuard(newOarkTCPGuard(baseDir))
	app.Use(app.TCPGuardMiddleware())
	wasmAuth := setupWasmSecurity(app, filepath.Join(baseDir, "public"))

	// Interchangeable RuleEngine powered by github.com/oarkflow/rules
	// (defaults to vayu.BuiltinRuleEngine when not set).
	const orderRulesBCL = `module "order_rules" {
  decision_schema "vip_tier" { effects [allow, deny] default deny strategy first_match }
  decision_table "vip_tier" {
    default deny
    hit_policy first
    row "vip-amount" {
      when { amount >= 100 }
      then { decision allow reason "vip" }
      reason "vip"
      reason_code "VIP"
    }
  }
}`
	ruleSvc := rules.NewService(storage.NewMemoryStore(), rules.Config{})
	rulesPath := os.Getenv("VAYU_RULES_FILE")
	if rulesPath == "" {
		rulesPath = filepath.Join(baseDir, "rules", "order_rules.bcl")
	}
	pubReq := rules.PublishRequest{Name: "order_rules", Source: orderRulesBCL}
	if _, err := os.Stat(rulesPath); err == nil {
		pubReq = rules.PublishRequest{Name: "order_rules", Path: rulesPath}
	}
	if _, err := ruleSvc.Publish(context.Background(), pubReq); err != nil {
		log.Fatal(err)
	}
	app.SetRuleEngine(vayu.RuleEngineFunc(func(ctx context.Context, rule string, facts map[string]any) (bool, error) {
		resp, err := ruleSvc.Evaluate(ctx, "order_rules", rules.EvaluateRequest{
			Decision: rule,
			Input:    facts,
		})
		if err != nil {
			return false, err
		}
		return resp != nil && resp.Report != nil && resp.Report.Decision.Effect == "allow", nil
	}))

	state := &automationState{}

	// 0. Interchangeable broker (github.com/oarkflow/broker) for background workers
	oarkBrk := newOarkBroker()
	if err := oarkBrk.Start(context.Background()); err != nil {
		log.Fatalf("broker start failed: %v", err)
	}
	app.SetBroker(oarkBrk)
	app.OnShutdown(func(*vayu.App) {
		_ = oarkBrk.Stop(context.Background())
	})

	// 1. Background queue consumer (Publish/Consume) + background action client
	actionClient := vayu.NewClient(
		vayu.ClientAllowPrivate(true),
		vayu.ClientRetries(2),
		vayu.ClientTimeout(3*time.Second),
	)
	app.Consume("actions", func(c vayu.Ctx) error {
		payload := c.Var("data")
		base := state.getBaseURL()
		entry := vayu.Map{
			"action": "http.notify",
			"data":   payload,
			"at":     time.Now().Format(time.RFC3339),
		}
		if base != "" {
			body, _ := json.Marshal(payload)
			status, _, err := actionClient.Post(base+"/api/actions/notify", body)
			entry["status"] = status
			entry["delivered"] = err == nil && status >= 200 && status < 300
			if err != nil {
				entry["error"] = err.Error()
			}
		} else {
			entry["delivered"] = true
			entry["mode"] = "in-process"
		}
		state.addAction(entry)
		app.Emit("action.completed", entry)
		return nil
	})

	app.Consume("fulfillment", func(c vayu.Ctx) error {
		payload := c.Var("data")
		entry := vayu.Map{
			"queue": "fulfillment",
			"data":  payload,
			"at":    time.Now().Format(time.RFC3339),
		}
		state.addJob(entry)
		app.Emit("job.processed", entry)
		return nil
	})

	// 2. Event listeners (Emit/OnEvent) -> trigger background action clients
	app.OnEvent("order.completed", func(c vayu.Ctx) error {
		data := c.Var("data")
		state.addEvent(vayu.Map{
			"event": "order.completed",
			"data":  data,
			"at":    time.Now().Format(time.RFC3339),
		})
		app.Publish("actions", vayu.Map{"trigger": "order.completed", "order": data})
		return nil
	})
	app.OnEvent("report.ready", func(c vayu.Ctx) error {
		data := c.Var("data")
		state.addEvent(vayu.Map{
			"event": "report.ready",
			"data":  data,
			"at":    time.Now().Format(time.RFC3339),
		})
		app.Publish("actions", vayu.Map{"trigger": "report.ready", "report": data})
		return nil
	})
	app.OnEvent("action.requested", func(c vayu.Ctx) error {
		data := c.Var("data")
		state.addEvent(vayu.Map{
			"event": "action.requested",
			"data":  data,
			"at":    time.Now().Format(time.RFC3339),
		})
		app.Publish("actions", vayu.Map{"trigger": "action.requested", "payload": data})
		return nil
	})

	// 3. Multi-step HTTP-bound workflow (app.Flow -> Then -> If -> Publish -> Emit)
	orderFlow := app.Flow("order-pipeline").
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
		If("vip_tier",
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
		)
	orderFlow.On("POST", "/api/orders")
	app.Route("POST", "/api/secured/orders").Use(wasmAuth).Then(orderFlow.Handler())

	// 4. Cron + interval triggers
	_ = app.Schedule("morning-report", "0 9 * * 1-5", func(c vayu.Ctx) error {
		app.Emit("report.ready", vayu.Map{"source": "cron", "at": time.Now().Format(time.RFC3339)})
		return nil
	})
	app.Every("heartbeat", 30*time.Second, func(c vayu.Ctx) error {
		state.heartbeats.Add(1)
		return nil
	})

	// 5. Direct queue & event HTTP endpoints + WASM-secured endpoints + UI routes
	jobsHandler := func(c vayu.Ctx) error {
		data := c.JSONData()
		app.Publish("fulfillment", data)
		return c.JSON(vayu.Map{"queued": true, "data": data})
	}
	reportHandler := func(c vayu.Ctx) error {
		app.Emit("report.ready", vayu.Map{"source": "manual", "at": time.Now().Format(time.RFC3339)})
		return c.JSON(vayu.Map{"emitted": "report.ready"})
	}
	emitHandler := func(c vayu.Ctx) error {
		var req struct {
			Event string `json:"event"`
			Data  any    `json:"data"`
		}
		if err := c.BindJSON(&req); err != nil || req.Event == "" {
			return vayu.Err(400, "event name required")
		}
		app.Emit(req.Event, req.Data)
		return c.JSON(vayu.Map{"emitted": req.Event})
	}
	app.Post("/api/jobs", jobsHandler)
	app.Post("/api/events/report", reportHandler)
	app.Post("/api/events/emit", emitHandler)

	app.Route("POST", "/api/secured/jobs").Use(wasmAuth).Then(jobsHandler)
	app.Route("POST", "/api/secured/events/report").Use(wasmAuth).Then(reportHandler)
	app.Route("POST", "/api/secured/events/emit").Use(wasmAuth).Then(emitHandler)
	app.Route("POST", "/api/secured/wf/:name").Use(wasmAuth).Then(func(c vayu.Ctx) error {
		return app.RunWorkflow(c.Params("name"), c)
	})
	app.Post("/api/actions/notify", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"accepted": true, "received_at": time.Now().Format(time.RFC3339)})
	})
	app.Get("/api/state", func(c vayu.Ctx) error {
		return c.JSON(state.snapshot())
	})
	app.Get("/", func(c vayu.Ctx) error {
		return c.Render("index", vayu.Map{"title": "Vayu Automation Hub", "version": assetVersion})
	})

	// 6. BCL graph workflows (workflows/*.bcl): iterators, loops, fan-out/fan-in, joins,
	// switch/exclusive gateways, retry/error ports, waits, dedupe, ...
	// Each is mounted at POST /api/wf/<name>.
	registerGraphWorkflows(app)

	app.SetEditorHandler(func(c vayu.Ctx) error {
		return c.RenderWithoutLayout("editor", vayu.Map{"title": "Vayu Workflow Editor", "version": assetVersion})
	})
	app.MountAdmin("/admin") // SPL visual editor at /admin/ui
	app.SSETrigger("/events/stream", "*")
	app.WSEventTrigger("/ws/events", "*")
	return app, state
}

func main() {
	app, state := newAutomationApp()
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8086"
	}
	if addr[0] == ':' {
		state.setBaseURL("http://127.0.0.1" + addr)
	} else {
		state.setBaseURL("http://" + addr)
	}
	go func() {
		if err := app.Listen(addr); err != nil {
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

// registerGraphWorkflows loads every embedded workflows/*.bcl definition.
func registerGraphWorkflows(app *vayu.App) {
	var err error
	// Custom node: fails the first {{failures}} attempts, then succeeds.
	app.RegisterNode("demo.flaky", func(c vayu.Ctx) error {
		want := 2
		if v, ok := c.JSONData().(map[string]any); ok {
			if f, ok := v["failures"].(float64); ok {
				want = int(f)
			}
		}
		n, _ := c.Var("attempts").(float64)
		c.Var("attempts", n+1)
		if int(n) < want {
			return fmt.Errorf("transient failure %d", int(n)+1)
		}
		return nil
	})
	catalog, err := loadBCLWorkflows(app, workflowFS, "workflows")
	if err != nil {
		log.Fatal(err)
	}
	// Catalog for the UI: metadata + graph (nodes/edges) of every workflow.
	app.Get("/api/workflows", func(c vayu.Ctx) error { return c.JSON(catalog) })
	// Recent executions with per-node traces (newest first), optional ?workflow=
	app.Get("/api/executions", func(c vayu.Ctx) error {
		want := c.Query("workflow")
		all := app.Executions()
		out := make([]*vayu.Execution, 0, 20)
		for i := len(all) - 1; i >= 0 && len(out) < 20; i-- {
			if want == "" || all[i].Workflow == want {
				out = append(out, all[i])
			}
		}
		return c.JSON(out)
	})
	// Resume a logic.waitEvent node (e.g. human approval / external callback).
	app.Post("/api/signal/:key", func(c vayu.Ctx) error {
		released := app.SignalWorkflow(c.Params("key"), c.JSONData())
		return c.JSON(vayu.Map{"key": c.Params("key"), "released": released})
	})
}
