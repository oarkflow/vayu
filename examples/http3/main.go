// HTTP/3 + HTTP/1.1/2 on the same app and handlers.
//
// Generate a dev cert:
//
//	openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj /CN=localhost
//
// Run: go run ./examples/http3
// Test: curl --http3 -k https://localhost:8443/   (curl with HTTP/3 support)
package main

import (
	"log"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New(vayu.Config{AltSvc: `h3=":8443"; ma=86400`})
	app.Get("/", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"hello": "vayu", "protocol": c.Protocol()})
	})
	app.Query("/search", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"method": c.Method(), "protocol": c.Protocol()})
	})
	if err := app.StartHTTP3(":8443", "cert.pem", "key.pem"); err != nil {
		log.Fatal(err)
	}
	log.Println("HTTP/3 (UDP) + HTTPS (TCP) on :8443")
	log.Fatal(app.ListenTLS(":8443", "cert.pem", "key.pem"))
}
