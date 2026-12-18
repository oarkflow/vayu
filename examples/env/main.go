// .env config with defaults tree + dot notation + full reload.
package main

import (
	"fmt"
	"log"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"

	_ "github.com/oarkflow/vayu/examples/env/config" // config/app.go, database.go, cache.go, ...
)

func main() {
	app := vayu.New(vayu.Config{
		EnvFile: ".env", EnvReload: true,
	})
	// Middleware defaults from config/middlewares.go + .env;
	// call-site options would override the tree.
	mw := middlewares.Configure(app)
	app.Use(mw.RequestID(), mw.Logger(), mw.Recover(), mw.ResponseTime())

	app.Get("/", func(c vayu.Ctx) error {
		return c.SendString(fmt.Sprintf("%s debug=%v port=%d db=%s pool=%d greeting=%s",
			app.ConfigString("app.name"), app.ConfigBool("app.debug"),
			app.ConfigInt("server.port"), app.ConfigString("database.url"),
			app.ConfigInt("database.pool.max"), app.Env("GREETING", "hi")))
	})
	app.Get("/page", func(c vayu.Ctx) error {
		return c.Render("home", vayu.Map{"Title": app.Env("GREETING", "hi")})
	})
	app.Get("/config", func(c vayu.Ctx) error { return c.JSON(app.ConfigAll()) })
	log.Fatal(app.Listen(":3000"))
}
