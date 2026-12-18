// Automation example: cron + interval + event + queue triggers,
// durable journal, encrypted credentials, visual editor at /admin/ui.
package main

import (
	"log"
	"os"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

func main() {
	app := vayu.New(vayu.Config{AppName: "automation", Cells: -1})
	app.Use(middlewares.Logger(), middlewares.Recover())

	if err := app.EnableJournal("./data"); err != nil {
		log.Fatal(err)
	}
	pass := os.Getenv("VAYU_CRED_PASSPHRASE")
	if pass == "" {
		log.Fatal("VAYU_CRED_PASSPHRASE must be set")
	}
	if err := app.OpenCredentialStore("./data/credentials.json", pass); err != nil {
		log.Fatal(err)
	}
	_ = app.SetCredential("demo-api", "sk-demo-secret")

	// Interval trigger workflow.
	app.Flow("heartbeat").
		Then(vayu.Named("log", func(c vayu.Ctx) error {
			log.Println("heartbeat", time.Now().Format(time.RFC3339))
			return nil
		}))
	_ = app.Schedule("morning-report", "0 9 * * 1-5", func(c vayu.Ctx) error {
		log.Println("morning report (weekdays 09:00)")
		app.Emit("report.ready", vayu.Map{"at": time.Now()})
		return nil
	})
	app.Every("tick", 30*time.Second, func(c vayu.Ctx) error {
		log.Println("tick")
		return nil
	})
	app.OnEvent("report.ready", func(c vayu.Ctx) error {
		log.Println("event report.ready:", c.Var("data"))
		return nil
	})
	app.Consume("jobs", func(c vayu.Ctx) error {
		log.Println("job:", c.Var("data"))
		return nil
	})
	app.Post("/jobs", func(c vayu.Ctx) error {
		app.Publish("jobs", c.JSONData())
		return c.JSON(vayu.Map{"queued": true})
	})
	app.MountAdmin("/admin") // editor: http://localhost:8086/admin/ui
	log.Println("automation on :8086, editor /admin/ui")
	log.Fatal(app.Listen(":8086"))
}
