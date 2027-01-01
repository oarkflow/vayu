package main

import (
	"flag"
	"log"
	"os"

	"github.com/oarkflow/fh"
	"github.com/oarkflow/fh/mw/apikey"
)

// benchBearer is the fh/Fiber secured-shape credential: a static bearer
// token, ambient until rotated (no expiry, scope, or revocation epoch).
// Bench-only; see bench/README.md for the asymmetry vs a Kavach cap.
const benchBearer = "bench-bearer-token-0123456789abcdef"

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

func largePayload() map[string]any {
	users := make([]any, 0, 50)
	for i := range 50 {
		users = append(users, map[string]any{
			"id":    i,
			"name":  "user",
			"email": "user@example.com",
			"address": map[string]any{
				"city":    "Kathmandu",
				"country": "Nepal",
				"zip":     "44600",
			},
			"tags": []string{"admin", "member", "verified"},
		})
	}
	return map[string]any{"count": len(users), "users": users}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:28082", "listen address")
	authFile := flag.String("auth-file", "", "write secured-shape Authorization header line to this file")
	flag.Parse()
	writeAuthFile(*authFile, "Authorization: Bearer "+benchBearer)

	// Fairness (bench/README.md "Fairness audit"): fh.New defaults to
	// ModeProduction, which silently caps MaxConnectionsPerIP at 100
	// (applyComplianceDefaults in fh v0.0.39 compliance.go) when unset.
	// All bench load comes from 127.0.0.1, so that per-IP cap dropped
	// every connection above 100 (io_errors=100 at c200, 400 at c500)
	// and fh effectively ran at ~100 achieved concurrency. Set the
	// same explicit 10,000-connection ceiling the Vayu/Fiber bench
	// servers use; handlers/payloads unchanged.
	app := fh.New(
		fh.WithDebug(false),
		fh.WithMaxConnections(10_000),
		fh.WithMaxConnectionsPerIP(10_000),
	)
	app.Get("/text", func(c fh.Ctx) error {
		return c.SendString("Hello, World!")
	})
	app.Get("/json", func(c fh.Ctx) error {
		return c.JSON(map[string]string{"hello": "world"})
	})
	app.Get("/users/:id", func(c fh.Ctx) error {
		return c.JSON(map[string]string{"id": c.Params("id")})
	})
	app.Get("/json/large", func(c fh.Ctx) error {
		return c.JSON(largePayload())
	})
	app.Get("/query", func(c fh.Ctx) error {
		return c.JSON(map[string]string{
			"q":     c.Query("q"),
			"page":  c.Query("page"),
			"limit": c.Query("limit"),
		})
	})
	app.Post("/echo", func(c fh.Ctx) error {
		var payload echoPayload
		if err := c.BodyParser(&payload); err != nil {
			return err
		}
		return c.JSON(map[string]any{
			"name":  payload.Name,
			"email": payload.Email,
			"age":   payload.Age,
			"tags":  payload.Tags,
		})
	})

	// Secured shape: fh's own apikey middleware, constant-time compare
	// (hmac.Equal) against the static bearer token. Note: fh's extractor
	// strips an "apikey " scheme but not "Bearer ", so the configured key
	// is the full header value.
	app.Get("/secured",
		apikey.New(apikey.Config{
			Header: "Authorization",
			Keys:   []string{"Bearer " + benchBearer},
		}),
		func(c fh.Ctx) error {
			return c.JSON(map[string]bool{"secured": true})
		})

	log.Printf("fh listening on %s", *addr)
	if err := app.Listen(*addr); err != nil {
		log.Printf("fh stopped: %v", err)
	}
}
