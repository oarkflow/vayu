// All-features example: security, errors, logging, observability,
// MCP, typed routes, workflow, rooms, vector search, GraphQL, flags.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	oa "github.com/oarkflow/authz"
	"github.com/oarkflow/authz/pkg/stores"
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
	mwauthz "github.com/oarkflow/vayu/middlewares/authz"
)

type CreateUser struct {
	Name  string `json:"name" validate:"required"`
	Email string `json:"email" validate:"required,email"`
}
type User struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

func main() {
	app := vayu.New(vayu.Config{AppName: "all-features"})

	// Security + observability middleware
	app.Use(middlewares.SecurityHeaders(middlewares.SecurityHeadersConfig{}))
	app.Use(middlewares.BotGuard())
	app.Use(app.PrometheusMiddleware())
	app.Use(app.SpanTracingMiddleware())
	app.Use(app.RequestLogger())
	fileStore, _ := vayu.NewFileStore("/tmp/vayu-sessions")
	_ = fileStore
	app.Use(app.Sessions(vayu.SessionConfig{
		Store: vayu.MemorySessionStore(), Secret: "demo-secret", Rolling: true,
	}))

	keys := middlewares.NewAPIKeyStore()
	fmt.Println("demo API key:", keys.Create("demo"))

	authzEngine := oa.NewEngine(
		stores.NewMemoryPolicyStore(),
		stores.NewMemoryRoleStore(),
		stores.NewMemoryACLStore(),
		stores.NewMemoryAuditStore(),
		oa.WithRoleMembershipStore(stores.NewMemoryRoleMembershipStore()),
	)
	_ = authzEngine.CreateRole(context.Background(), &oa.Role{
		ID:          "admin",
		Name:        "admin",
		Permissions: []oa.Permission{{Action: "*", Resource: "*"}},
	})
	_ = authzEngine.CreateRole(context.Background(), &oa.Role{
		ID:          "viewer",
		Name:        "viewer",
		Permissions: []oa.Permission{{Action: "read", Resource: "users:*"}},
	})
	app.SetAuthorizer(mwauthz.New(authzEngine))

	app.Get("/", func(c vayu.Ctx) error {
		return c.JSONBuilder().Str("hello", "vayu").Send()
	})
	vayu.PostT(app, "/users", func(c vayu.Ctx, req CreateUser) (User, error) {
		return User{ID: 1, Name: req.Name, Email: req.Email}, nil
	})
	app.Route("GET", "/admin").Use(middlewares.APIKeyAuth(keys)).Then(func(c vayu.Ctx) error {
		return c.JSONMap(vayu.Map{"owner": c.Locals("api_owner")})
	})
	app.Get("/boom", func(c vayu.Ctx) error {
		return vayu.NewError("not_found", "demo error").WithField("id", 42)
	})

	// Workflow + LLM mock + vector search
	app.RegisterLLM(vayu.MockLLM{})
	app.Flow("greet").Then(func(c vayu.Ctx) error {
		c.Var("prompt", "hello")
		return nil
	}, "llm.chat", func(c vayu.Ctx) error {
		return c.SendString(fmt.Sprint(c.Var("llm_output")))
	}).On("GET", "/greet")
	app.Vectors().Add("doc1", []float64{1, 0, 0}, vayu.Map{"title": "Go"})
	app.Get("/search", func(c vayu.Ctx) error {
		return c.JSON(app.Vectors().Search([]float64{1, 0, 0}, 5))
	})

	// GraphQL, flags, rooms
	app.GraphQLField("hello", func(c vayu.Ctx, args vayu.Map) (any, error) {
		return "world", nil
	})
	app.MountGraphQL("/graphql")
	middlewares.Flags(app).Set("new-ui", 50)
	app.Room("lobby").Join("demo", func(data any) { fmt.Println("room:", data) })

	// Discovery / ops
	app.MountManifest()
	app.MountMCP("/mcp")
	app.MountPrometheus("/metrics")
	app.MountHealth()
	middlewares.MountSecurityTxt(app, "mailto:security@example.com")
	middlewares.MountOIDCDiscovery(app, "http://localhost:3000")
	app.Get("/sdk.ts", func(c vayu.Ctx) error {
		return c.SendString(app.GenerateTypeScriptSDK("http://localhost:3000"))
	})
	app.Get("/session", func(c vayu.Ctx) error {
		sess := c.Sess()
		count, _ := sess.Get("count").(float64)
		sess.Set("count", count+1)
		sess.Flash("notice", "hello")
		c.SetEncryptedCookie("prefs", "dark-mode", "demo-secret", vayu.CookieOptions{HTTPOnly: true})
		return c.JSONMap(vayu.Map{"count": count + 1, "new": sess.IsNew()})
	})
	app.Get("/sbom", func(c vayu.Ctx) error { return c.JSON(middlewares.SBOM(app)) })

	_ = time.Now
	log.Fatal(app.Listen(":3000"))
}
