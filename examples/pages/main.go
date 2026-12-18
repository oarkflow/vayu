// Server-rendered pages example (templates in ./views).
package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

func main() {
	// Create demo templates if missing.
	_ = os.MkdirAll("views", 0o755)
	_ = os.WriteFile(filepath.Join("views", "home.html"),
		[]byte(`{{define "home"}}<!doctype html><html><head><title>{{.Title}}</title></head><body><h1>{{.Title}}</h1><p>Hello {{.Name}} — rendered by Vayu page engine.</p><ul>{{range .Items}}<li>{{.}}</li>{{end}}</ul></body></html>{{end}}`), 0o644)

	app := vayu.New()
	app.Use(middlewares.Logger(), middlewares.Recover())
	if err := app.Templates("views/*.html"); err != nil {
		log.Fatal(err)
	}
	app.Page("/", "home", func(c vayu.Ctx) (any, error) {
		return vayu.Map{"Title": "Vayu Pages", "Name": "Sujit",
			"Items": []string{"fast router", "workflow DAG", "page render"}}, nil
	})
	app.Post("/subscribe", func(c vayu.Ctx) error {
		email := c.FormValue("email")
		if email == "" {
			return vayu.Err(422, "email required")
		}
		return c.Redirect("/?subscribed=1")
	})
	log.Println("pages on :8081")
	log.Fatal(app.Listen(":8081"))
}
