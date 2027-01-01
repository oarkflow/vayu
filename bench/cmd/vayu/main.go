package main

import (
	"flag"
	"log"
	"os"
	"time"

	"github.com/oarkflow/vayu"
)

// writeAuthFile hands the secured-shape credential to run.sh / the load
// generator as one header line. Bench-only material; never a real secret.
func writeAuthFile(path, headerLine string) {
	if path == "" {
		return
	}
	if err := os.WriteFile(path, []byte(headerLine+"\n"), 0o600); err != nil {
		log.Fatalf("write auth file: %v", err)
	}
}

type echoPayload struct {
	Name  string   `json:"name"`
	Email string   `json:"email"`
	Age   int      `json:"age"`
	Tags  []string `json:"tags"`
}

func largePayload() vayu.Map {
	users := make([]any, 0, 50)
	for i := range 50 {
		users = append(users, vayu.Map{
			"id":    i,
			"name":  "user",
			"email": "user@example.com",
			"address": vayu.Map{
				"city":    "Kathmandu",
				"country": "Nepal",
				"zip":     "44600",
			},
			"tags": []string{"admin", "member", "verified"},
		})
	}
	return vayu.Map{"count": len(users), "users": users}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:28081", "listen address")
	authFile := flag.String("auth-file", "", "write secured-shape Authorization header line to this file")
	// Transport A/B knobs (defaults = the pinned bench config in
	// bench/README.md fairness audit; flags exist so a suspect knob
	// can be isolated without editing code between legs).
	cells := flag.Int("cells", -1, "Config.Cells")
	// One acceptor per cell: cells already parallelize accept across
	// GOMAXPROCS listeners; extra acceptors per listener only park
	// goroutines on the same cores (v7.3.6 A/B: acc4 text c50
	// medians ~6% below acc1/cells1 on the VM). Backlog 4096 +
	// load-gen ramp/redial cover dial bursts.
	acceptors := flag.Int("acceptors", 1, "Config.Acceptors")
	backlog := flag.Int("backlog", 4096, "Config.ListenBacklog")
	reactor := flag.String("reactor", "goroutine", "Config.Reactor")
	flag.Parse()

	// Secured shape: Kavach Require with HMAC cap verification. The cap
	// minted below is attenuated (one action, one resource, tenant /
	// audience / purpose bound, epoch-revocable) but REUSABLE within its
	// 2h expiry (MaxUses 0) because the load generator replays it — it is
	// deliberately NOT a max_uses=1 cap. See bench/README.md for the
	// asymmetry vs the fh/Fiber bearer check.
	issuer, err := vayu.NewHMACCapIssuer([]byte("bench-only-cap-key-at-least-32-bytes!!"))
	if err != nil {
		log.Fatal(err)
	}
	spec := vayu.CapSpec{
		Action: "bench:secured", Resource: "bench/secured",
		Tenant: "bench", Audience: "bench", Purpose: "bench",
	}
	capv, err := issuer.Mint(vayu.CapClaims{
		Action: spec.Action, Resource: spec.Resource,
		Tenant: spec.Tenant, Audience: spec.Audience, Purpose: spec.Purpose,
		Subject: "bench-load", ExpiresAt: time.Now().Add(2 * time.Hour),
		// MaxUses 0 = unlimited within expiry (reusable; labelled as such).
	})
	if err != nil {
		log.Fatal(err)
	}
	writeAuthFile(*authFile, "Authorization: Cap "+capv.Token())

	app := vayu.New(vayu.Config{
		Cells:                 *cells,
		DisableStartupMessage: true,
		Reactor:               *reactor,
		// Fairness (bench/README.md "Fairness audit"): MaxConns /
		// MaxConnsPerIP default to unlimited (0) outside Hardened;
		// pin the same explicit 10,000-connection ceiling as the
		// fh/Fiber bench servers. Admission is accept-time only and
		// the engine is already "goroutine", so no path changes.
		MaxConns:      10_000,
		ListenBacklog: *backlog, // explicit deep queue vs dial bursts (darwin somaxconn default 128)
		Acceptors:     *acceptors,
		MaxConnsPerIP: 10_000,
		Caps:          vayu.NewCapConfig(vayu.WithCapIssuer(issuer)),
	})
	app.Get("/text", func(c vayu.Ctx) error {
		return c.SendString("Hello, World!")
	})
	app.Get("/json", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"hello": "world"})
	})
	app.Get("/users/:id", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"id": c.Params("id")})
	})
	app.Get("/json/large", func(c vayu.Ctx) error {
		return c.JSON(largePayload())
	})
	app.Get("/query", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{
			"q":     c.Query("q"),
			"page":  c.Query("page"),
			"limit": c.Query("limit"),
		})
	})
	app.Post("/echo", func(c vayu.Ctx) error {
		var payload echoPayload
		if err := c.BindJSON(&payload); err != nil {
			return err
		}
		return c.JSON(vayu.Map{
			"name":  payload.Name,
			"email": payload.Email,
			"age":   payload.Age,
			"tags":  payload.Tags,
		})
	})

	app.Route("GET", "/secured").
		Use(vayu.Require(spec)).
		Then(func(c vayu.Ctx) error {
			return c.JSON(vayu.Map{"secured": true})
		})

	log.Printf("vayu listening on %s", *addr)
	if err := app.Start(*addr); err != nil {
		log.Printf("vayu stopped: %v", err)
		return
	}
	select {}
}
