package main

import (
	"flag"
	"log"

	"github.com/oarkflow/vayu"
)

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
	flag.Parse()

	app := vayu.New(vayu.Config{
		Cells:                 -1,
		DisableStartupMessage: true,
		Reactor:               "goroutine",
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

	log.Printf("vayu listening on %s", *addr)
	if err := app.Start(*addr); err != nil {
		log.Printf("vayu stopped: %v", err)
		return
	}
	select {}
}
