package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	oa "github.com/oarkflow/authz"
	"github.com/oarkflow/authz/pkg/stores"
	oarktpl "github.com/oarkflow/template"
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
	mwauthz "github.com/oarkflow/vayu/middlewares/authz"
	"github.com/oarkflow/vayu/middlewares/rbac"
)

type LoginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (r LoginReq) Validate() error {
	if r.Username == "" || r.Password == "" {
		return errors.New("username and password are required")
	}
	return nil
}

type LoginRes struct {
	Token     string `json:"token"`
	ExpiresIn int    `json:"expires_in"`
}

type InvoiceReq struct {
	Customer string  `json:"customer"`
	Amount   float64 `json:"amount"`
}

func (r InvoiceReq) Validate() error {
	if r.Customer == "" || r.Amount <= 0 {
		return errors.New("customer and positive amount are required")
	}
	return nil
}

type InvoiceRes struct {
	ID       string  `json:"id"`
	Customer string  `json:"customer"`
	Amount   float64 `json:"amount"`
	Tenant   string  `json:"tenant"`
}

func newEnterpriseApp() (*vayu.App, *vayu.WebhookDispatcher, string) {
	const jwtSecret = "enterprise-demo-jwt-secret-change-me"

	logger := vayu.NewStructuredLoggerWithConfig(
		vayu.WithLogLevel(vayu.LogInfo),
		vayu.WithLogFormat("stdout"),
		vayu.WithLogTimeFormat(time.DateTime),
		vayu.WithLogUTC(false),
	)

	app := vayu.New(vayu.Config{
		AppName:               "vayu-enterprise",
		MaxConns:              10000,
		MaxInFlight:           4000,
		MaxGoroutines:         8000,
		MaxHeapBytes:          1 << 30,
		ReadTimeout:           10 * time.Second,
		WriteTimeout:          20 * time.Second,
		IdleTimeout:           60 * time.Second,
		ShutdownGrace:         15 * time.Second,
		MaxHeaderBytes: 64 << 10,
		MaxBodyBytes:   4 << 20,
	}).UseLogger(logger).SetErrorOptions(vayu.ErrorOptions{
		Environment:      vayu.EnvProduction,
		ProblemTypeBase:  "https://errors.example.com",
		IncludeRequestID: true,
		IncludeTimestamp: true,
		IncludeInstance:  true,
		LogInternal:      false,
	})

	// Lifecycle hooks
	app.OnStartup(func(a *vayu.App) {
		a.ActiveLogger().Info("enterprise startup", vayu.Map{"app": "vayu-enterprise"})
	}).OnShutdown(func(a *vayu.App) {
		a.ActiveLogger().Info("enterprise shutting down", vayu.Map{"in_flight": a.InFlight()})
	})

	// Interchangeable RBAC powered by github.com/oarkflow/authz
	authzEngine := oa.NewEngine(
		stores.NewMemoryPolicyStore(),
		stores.NewMemoryRoleStore(),
		stores.NewMemoryACLStore(),
		stores.NewMemoryAuditStore(),
		oa.WithRoleMembershipStore(stores.NewMemoryRoleMembershipStore()),
	)
	_ = authzEngine.CreateRole(context.Background(), &oa.Role{
		ID:       "admin",
		TenantID: "acme",
		Name:     "admin",
		Permissions: []oa.Permission{
			{Action: "read", Resource: "invoices:*"},
			{Action: "write", Resource: "invoices:*"},
			{Action: "read", Resource: "admin:*"},
		},
	})
	_ = authzEngine.CreateRole(context.Background(), &oa.Role{
		ID:       "viewer",
		TenantID: "acme",
		Name:     "viewer",
		Permissions: []oa.Permission{
			{Action: "read", Resource: "invoices:*"},
		},
	})
	app.SetAuthorizer(mwauthz.New(authzEngine, mwauthz.WithDefaultTenant("acme")))

	apiKeys := middlewares.NewAPIKeyStore()
	serviceAPIKey := apiKeys.Create("service-worker")

	lockout := middlewares.NewLockout(3, time.Minute, 5*time.Minute)
	blacklist := middlewares.NewTokenBlacklist()
	ipRep := middlewares.NewIPReputationStore(10, 15*time.Minute)

	// Outbound webhook dispatcher drained automatically on Shutdown
	webhooks := vayu.NewWebhookDispatcher(vayu.WebhookDispatcherConfig{
		Workers:     2,
		MaxRetries:  2,
		BaseBackoff: 20 * time.Millisecond,
	}).AttachToApp(app)

	// Interchangeable template engine powered by github.com/oarkflow/spl via github.com/oarkflow/template
	_, thisFile, _, _ := runtime.Caller(0)
	baseDir := filepath.Dir(thisFile)
	splEngine := oarktpl.NewSPL(filepath.Join(baseDir, "views"), ".html").Config(oarktpl.SPLConfig{
		Directory:  filepath.Join(baseDir, "views"),
		Extension:  ".html",
		SecureMode: false,
		Globals: map[string]any{
			"appName": "Vayu Enterprise",
			"env":     "production",
		},
	})
	app.SetTemplateEngine(splEngine).Layout("layout")
	app.Static("/assets", filepath.Join(baseDir, "public"))

	app.Get("/", func(c vayu.Ctx) error {
		return c.Render("index", vayu.Map{
			"title":   "Vayu Enterprise Control Plane",
			"heading": "Enterprise Control Plane",
		})
	})

	// Global security, observability & resilience stack
	app.Use(
		middlewares.Recover(),
		middlewares.RequestID(),
		middlewares.CorrelationID(),
		app.RequestLogger(vayu.RequestLoggerFormat("stdout"), vayu.RequestLoggerTimeFormat(time.DateTime)),
		middlewares.Timeout(5*time.Second),
		middlewares.LoadShed(middlewares.LoadShedMaxInFlight(4000)),
		middlewares.SlidingWindowLimit(500, time.Minute),
		middlewares.IPReputation(ipRep),
		middlewares.EarlyData(),
		middlewares.FetchMetadata(),
		middlewares.CORS(),
		middlewares.SecurityHeaders(middlewares.SecurityHeadersConfig{}),
		middlewares.Decompress(middlewares.DecompressMaxBytes(4<<20)),
		middlewares.Compress(),
		middlewares.SlowLog(500*time.Millisecond, func(method, path string, dur time.Duration) {
			app.ActiveLogger().Warn("slow request", vayu.Map{"method": method, "path": path, "dur": dur.String()})
		}),
	)

	// Public discovery, health, metrics, OpenAPI & pprof
	app.Health("/healthz")
	app.MountMetrics("/metrics")
	app.MountOpenAPI("/openapi.json", "Vayu Enterprise API", "1.0.0")
	middlewares.MountSecurityTxt(app, "security@example.com")
	middlewares.MountOIDCDiscovery(app, "https://auth.example.com")
	middlewares.MountPprof(app)

	// Auth endpoints: Login with brute-force lockout + JWT issuance, Logout with token revocation
	vayu.HandlePost(app, "/auth/login", func(c vayu.Ctx, req LoginReq) (LoginRes, error) {
		if err := lockout.Check(req.Username); err != nil {
			return LoginRes{}, vayu.NewError("rate_limited", "account temporarily locked")
		}
		if req.Username != "alice" || req.Password != "s3cr3t!" {
			lockout.Fail(req.Username)
			return LoginRes{}, vayu.NewError("unauthorized", "invalid credentials")
		}
		lockout.Success(req.Username)
		tok, err := middlewares.JWTSign(jwtSecret, vayu.Map{
			"sub":  req.Username,
			"role": "admin",
		}, time.Hour)
		if err != nil {
			return LoginRes{}, err
		}
		return LoginRes{Token: tok, ExpiresIn: 3600}, nil
	})

	rejectRevoked := func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			auth := c.Get("Authorization")
			if len(auth) > 7 && blacklist.IsRevoked(auth[7:]) {
				return vayu.NewError("unauthorized", "token revoked")
			}
			return next(c)
		}
	}

	app.Route("POST", "/auth/logout").
		Use(rejectRevoked, middlewares.JWTAuth(jwtSecret)).
		Then(func(c vayu.Ctx) error {
			auth := c.Get("Authorization")
			if len(auth) > 7 {
				blacklist.Revoke(auth[7:], time.Now().Add(time.Hour))
			}
			return c.JSON(vayu.Map{"revoked": true})
		})

	extractRole := func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if claims, ok := c.Locals("claims").(vayu.Map); ok {
				if role, ok := claims["role"].(string); ok {
					c.Locals("role", role)
				}
			}
			return next(c)
		}
	}

	// Protected API v1 group: JWT + Blacklist + Role extraction + Tenant + RequestHash + Conditional ETag
	api := app.Group("/api/v1",
		rejectRevoked, middlewares.JWTAuth(jwtSecret), extractRole,
		middlewares.Tenant(middlewares.TenantRequired(true)),
		middlewares.RequestHash(true),
		middlewares.Conditional(),
	)
	api.Get("/invoices", rbac.RequirePermission(nil, "invoices:read")(func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{
			"tenant": c.Locals("tenant"),
			"items":  []string{"inv_001", "inv_002"},
		})
	}))
	app.Route("POST", "/api/v1/invoices").
		Use(
			rejectRevoked, middlewares.JWTAuth(jwtSecret), extractRole,
			middlewares.Tenant(middlewares.TenantRequired(true)),
			rbac.RequirePermission(nil, "invoices:write"),
			middlewares.RequestDedup(30*time.Second),
			middlewares.Policy(func(c vayu.Ctx) (bool, string) {
				return c.Locals("tenant") != "blocked-tenant", "tenant suspended by policy"
			}),
		).
		Then(func(c vayu.Ctx) error {
			var req InvoiceReq
			if err := c.BindJSON(&req); err != nil {
				return vayu.NewError("bad_request", "invalid JSON").WithCause(err)
			}
			if err := req.Validate(); err != nil {
				return vayu.NewError("validation", err.Error())
			}
			return c.JSON(InvoiceRes{
				ID:       "inv_100",
				Customer: req.Customer,
				Amount:   req.Amount,
				Tenant:   c.Locals("tenant").(string),
			})
		})

	// Service-to-service endpoint protected by API Key
	app.Route("GET", "/internal/status").
		Use(middlewares.APIKeyAuth(apiKeys)).
		Then(func(c vayu.Ctx) error {
			return c.JSON(vayu.Map{"service": c.Locals("api_owner"), "status": "healthy"})
		})

	// Inbound webhook protected by HMAC-SHA256 + ReplayGuard
	app.Route("POST", "/webhooks/events").
		Use(middlewares.WebhookVerify("whsec_enterprise"), middlewares.ReplayGuard()).
		Then(func(c vayu.Ctx) error {
			return c.JSON(vayu.Map{"accepted": true})
		})

	return app, webhooks, serviceAPIKey
}

func main() {
	app, _, _ := newEnterpriseApp()
	go func() {
		app.ActiveLogger().Info("server listening", vayu.Map{"addr": ":8080", "url": "http://localhost:8080"})
		if err := app.Listen(":8080"); err != nil {
			log.Printf("listen: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = app.Shutdown(ctx)
}
