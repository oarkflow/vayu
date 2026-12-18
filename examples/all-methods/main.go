// Every HTTP method example, including QUERY, CONNECT, EXCHANGE, custom.
package main

import (
	"log"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

func main() {
	app := vayu.New()
	app.Use(middlewares.Logger(), middlewares.Recover())

	echo := func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"method": c.Method(), "path": c.Path(),
			"protocol": c.Protocol(), "body": c.JSONData()})
	}
	app.Get("/echo", echo)
	app.Post("/echo", echo)
	app.Put("/echo", echo)
	app.Patch("/echo", echo)
	app.Delete("/echo", echo)
	app.Query("/echo", echo)    // safe + body
	app.Exchange("/echo", echo) // extension method
	app.Propfind("/echo", echo) // WebDAV
	app.RegisterMethod("FROBNICATE", vayu.Method{Safe: false, Idempotent: true, Body: vayu.BodyRequired})
	app.Method("FROBNICATE", "/echo", echo)
	app.All("/all", echo)
	// CONNECT tunnel: curl -x http://localhost:8084 https://example.com
	app.Connect("*", func(c vayu.Ctx) error {
		log.Println("CONNECT", c.Authority())
		return c.Tunnel(c.Authority())
	})
	app.MountAdmin("/admin") // GET /admin/methods lists semantics
	log.Println("all-methods on :8084")
	log.Fatal(app.Listen(":8084"))
}
