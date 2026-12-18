// Workflow/DAG example: branching, parallel, retry, JSON workflow, admin traces.
package main

import (
	"log"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

func main() {
	app := vayu.New()
	app.Use(middlewares.Logger(), middlewares.Recover())

	auth := vayu.Named("auth", func(c vayu.Ctx) error {
		if c.Get("Authorization") == "" {
			return vayu.Err(401, "login required")
		}
		return nil
	})
	reserve := vayu.Named("reserve-stock", func(c vayu.Ctx) error {
		c.Var("stock", "reserved")
		return nil
	})
	charge := vayu.Named("charge-card", vayu.RetryNode(3, 100*time.Millisecond,
		func(c vayu.Ctx) error { c.Var("payment", "paid"); return nil }))
	notify := vayu.Named("notify", func(c vayu.Ctx) error { return nil })

	app.Flow("checkout").
		Then(auth).
		Then(vayu.Named("validate", vayu.ValidateRequired("total"))).
		If("{{ $json.total > 0 }}",
			func(c vayu.Ctx) error { c.Var("branch", "positive"); return nil },
			func(c vayu.Ctx) error { return vayu.Err(400, "total must be positive") }).
		Parallel(vayu.AllMustSucceed, reserve, charge).
		Join().
		Then(notify).
		Timeout(5*time.Second).
		Respond(201, func(c vayu.Ctx) any {
			return vayu.Map{"ok": true, "stock": c.Var("stock"), "payment": c.Var("payment")}
		}).
		On("POST", "/checkout")

	// Same idea as JSON (n8n-style graph): trigger -> if -> respond branches.
	_, err := app.LoadWorkflowJSON([]byte(`{
	  "name": "discount-check",
	  "triggers": [{"type":"http.route","method":"POST","path":"/discount"}],
	  "nodes": [
	    {"name":"Check","type":"logic.if","config":{"condition":"{{ $json.amount >= 1000 }}"}},
	    {"name":"Big","type":"http.respond","config":{"status":200,"body":{"discount":"10%"}}},
	    {"name":"Small","type":"http.respond","config":{"status":200,"body":{"discount":"0%"}}}
	  ],
	  "edges": [
	    {"from":"Check","port":"true","to":"Big","label":"big order"},
	    {"from":"Check","port":"false","to":"Small","label":"small order"}
	  ]
	}`))
	if err != nil {
		log.Fatal(err)
	}
	app.MountAdmin("/admin") // GET /admin/executions shows traces
	log.Println("workflow on :8083  (POST /checkout, POST /discount)")
	log.Fatal(app.Listen(":8083"))
}
