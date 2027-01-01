package main

import (
	"crypto/subtle"
	"flag"
	"log"
	"os"

	fiber "github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/keyauth"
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

func largePayload() fiber.Map {
	users := make([]any, 0, 50)
	for i := range 50 {
		users = append(users, fiber.Map{
			"id":    i,
			"name":  "user",
			"email": "user@example.com",
			"address": fiber.Map{
				"city":    "Kathmandu",
				"country": "Nepal",
				"zip":     "44600",
			},
			"tags": []string{"admin", "member", "verified"},
		})
	}
	return fiber.Map{"count": len(users), "users": users}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:28083", "listen address")
	authFile := flag.String("auth-file", "", "write secured-shape Authorization header line to this file")
	flag.Parse()
	writeAuthFile(*authFile, "Authorization: Bearer "+benchBearer)

	app := fiber.New(fiber.Config{
		AppName: "gofiber-v3",
		// Fairness (bench/README.md "Fairness audit"): Fiber/fasthttp
		// default Concurrency is 256*1024, already far above the sweep;
		// pin the same explicit 10,000-connection ceiling as the
		// Vayu/fh bench servers so the cap is equal and visible.
		Concurrency: 10_000,
	})
	app.Get("/text", func(c fiber.Ctx) error {
		return c.SendString("Hello, World!")
	})
	app.Get("/json", func(c fiber.Ctx) error {
		return c.JSON(map[string]string{"hello": "world"})
	})
	app.Get("/users/:id", func(c fiber.Ctx) error {
		return c.JSON(map[string]string{"id": c.Params("id")})
	})
	app.Get("/json/large", func(c fiber.Ctx) error {
		return c.JSON(largePayload())
	})
	app.Get("/query", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"q":     c.Query("q"),
			"page":  c.Query("page"),
			"limit": c.Query("limit"),
		})
	})
	app.Post("/echo", func(c fiber.Ctx) error {
		var payload echoPayload
		if err := c.Bind().JSON(&payload); err != nil {
			return err
		}
		return c.JSON(fiber.Map{
			"name":  payload.Name,
			"email": payload.Email,
			"age":   payload.Age,
			"tags":  payload.Tags,
		})
	})

	// Secured shape: Fiber's own keyauth middleware (default extractor:
	// "Authorization: Bearer <key>") with a constant-time validator
	// against the static bearer token.
	app.Get("/secured",
		keyauth.New(keyauth.Config{
			Validator: func(c fiber.Ctx, key string) (bool, error) {
				return subtle.ConstantTimeCompare([]byte(key), []byte(benchBearer)) == 1, nil
			},
		}),
		func(c fiber.Ctx) error {
			return c.JSON(map[string]bool{"secured": true})
		})

	log.Printf("gofiber listening on %s", *addr)
	if err := app.Listen(*addr, fiber.ListenConfig{DisableStartupMessage: true}); err != nil {
		log.Printf("gofiber stopped: %v", err)
	}
}
