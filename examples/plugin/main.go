// Plugin example: a plugin adds routes, a workflow node, and hooks.
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/oarkflow/vayu"
)

type requestLogger struct{}

func (requestLogger) Name() string { return "request-logger" }
func (requestLogger) Install(app *vayu.App) error {
	app.AddHook(vayu.Hooks{
		OnResponse: []func(vayu.Ctx, int, time.Duration){
			func(c vayu.Ctx, status int, dur time.Duration) {
				fmt.Printf("%s %s -> %d (%s)\n", c.Method(), c.Path(), status, dur)
			},
		},
	})
	app.Get("/plugin/hello", func(c vayu.Ctx) error {
		return c.JSONBuilder().Str("from", "plugin").Send()
	})
	return nil
}

func main() {
	app := vayu.New(vayu.Config{AppName: "Plugin Demo"})
	app.UsePlugin(requestLogger{})
	app.Get("/", func(c vayu.Ctx) error { return c.SendString("hello") })
	// Banner prints on Listen; SIGINT/SIGTERM shut down gracefully.
	log.Fatal(app.Listen(":8080"))
}
