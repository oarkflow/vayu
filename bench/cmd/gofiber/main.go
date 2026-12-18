package main

import (
	"flag"
	"log"

	fiber "github.com/gofiber/fiber/v3"
)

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
	flag.Parse()

	app := fiber.New(fiber.Config{
		AppName: "gofiber-v3",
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

	log.Printf("gofiber listening on %s", *addr)
	if err := app.Listen(*addr, fiber.ListenConfig{DisableStartupMessage: true}); err != nil {
		log.Printf("gofiber stopped: %v", err)
	}
}
