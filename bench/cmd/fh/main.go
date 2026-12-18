package main

import (
	"flag"
	"log"

	"github.com/oarkflow/fh"
)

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
	flag.Parse()

	app := fh.New(fh.WithDebug(false))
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

	log.Printf("fh listening on %s", *addr)
	if err := app.Listen(*addr); err != nil {
		log.Printf("fh stopped: %v", err)
	}
}
