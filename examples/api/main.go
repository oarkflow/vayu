// REST API example: CRUD, auth, QUERY, EXCHANGE, OpenAPI, admin.
package main

import (
	"log"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

func main() {
	app := vayu.New(vayu.Config{AppName: "api-example"})
	app.Use(middlewares.Logger(), middlewares.Recover(), middlewares.CORS(), middlewares.RequestID())

	app.Get("/", func(c vayu.Ctx) error { return c.SendString("Hello, Vayu!") })
	app.Health("/healthz")

	users := map[string]vayu.Map{"1": {"id": "1", "name": "Sujit"}}
	api := app.Group("/api/v1")
	api.Get("/users/:id<int>", func(c vayu.Ctx) error {
		u, ok := users[c.Params("id")]
		if !ok {
			return vayu.Err(404, "user not found")
		}
		return c.JSON(u)
	})
	api.Post("/users", func(c vayu.Ctx) error {
		var in struct {
			Name string `json:"name"`
		}
		if err := c.BindJSON(&in); err != nil {
			return err
		}
		c.Status(201)
		return c.JSON(vayu.Map{"id": "2", "name": in.Name})
	})
	// QUERY: safe search with a body.
	app.Query("/search", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"query": c.JSONData(), "results": []string{}})
	})
	// EXCHANGE: custom method with registered semantics.
	app.Exchange("/swap", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"exchanged": c.JSONData()})
	})
	// Pipeline route with auth.
	app.Route("DELETE", "/api/v1/users/:id").
		Use(middlewares.AuthBearer("secret-token")).
		Then(func(c vayu.Ctx) error { return c.NoContent() })

	app.MountOpenAPI("/openapi.json", "API Example", "1.0.0")
	app.MountAdmin("/admin")
	log.Println("listening on :8080")
	log.Fatal(app.Listen(":8080"))
}
