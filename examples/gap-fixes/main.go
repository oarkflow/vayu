// gap-fixes: demonstrates the v7.2.0 additions in one small server.
//
//   - optional route params (/files/:name?) and new constraints
//     (<uint>, <alphanum>, <float>, strict <uuid>, bare/regex patterns)
//   - NotFoundHandler / MethodNotAllowedHandler running inside global
//     middleware (so request IDs, CORS etc. also apply to 404/405)
//   - AllowedHosts (wildcard allowlist) and SecureByDefault headers
//   - HandlerTimeout (504), MaxHeaderCount (431), RequestHeadHandler
//   - TLSState/ClientCertificates on Ctx (nil over plain HTTP)
//   - basicauth with PBKDF2-hashed users and a per-IP rate limit
package main

import (
	"log"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw"
)

func main() {
	app := vayu.New(vayu.Config{
		AppName:         "gap-fixes",
		SecureByDefault: true,
		AllowedHosts:    []string{"localhost", "127.0.0.1", "*.example.test"},
		HandlerTimeout:  500 * time.Millisecond,
		MaxHeaderCount:  40,
		RequestHeadHandler: func(c vayu.Ctx) error {
			if c.Get("X-Blocked") != "" {
				return vayu.Err(403, "blocked by head handler")
			}
			return nil
		},
		NotFoundHandler: func(c vayu.Ctx) error {
			c.Status(404)
			return c.JSON(vayu.Map{"error": "no such route", "path": c.Path()})
		},
		MethodNotAllowedHandler: func(c vayu.Ctx) error {
			c.Status(405)
			return c.JSON(vayu.Map{"error": "method not allowed"})
		},
	})
	// Global middleware now also wraps 404/405/OPTIONS responses.
	app.Use(mw.RequestID())

	// Optional parameter: matches /files and /files/report.
	app.Get("/files/:name?", func(c vayu.Ctx) error {
		n := c.Params("name")
		if n == "" {
			n = "(all)"
		}
		return c.JSON(vayu.Map{"file": n})
	})

	// Constraints.
	app.Get("/n/:id<uint>", func(c vayu.Ctx) error { return c.JSON(vayu.Map{"uint": c.Params("id")}) })
	app.Get("/code/:c<alphanum>", func(c vayu.Ctx) error { return c.JSON(vayu.Map{"code": c.Params("c")}) })
	app.Get("/price/:p<float>", func(c vayu.Ctx) error { return c.JSON(vayu.Map{"price": c.Params("p")}) })
	app.Get("/id/:u<uuid>", func(c vayu.Ctx) error { return c.JSON(vayu.Map{"uuid": c.Params("u")}) })
	app.Get("/year/:y<regex:(19|20)[0-9]{2}>", func(c vayu.Ctx) error { return c.JSON(vayu.Map{"year": c.Params("y")}) })

	// Handler timeout: sleeps past HandlerTimeout -> 504.
	app.Get("/slow", func(c vayu.Ctx) error {
		time.Sleep(time.Second)
		return c.SendString("too late")
	})

	// TLS info is nil over plain HTTP.
	app.Get("/tls", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"tls": c.TLSState() != nil, "client_certs": len(c.ClientCertificates())})
	})

	// Basic auth with hashed credentials, behind a per-IP rate limit.
	hash := vayu.HashPasswordPBKDF2("s3cret")
	secure := app.Group("/secure")
	secure.Use(
		mw.PerIPRateLimit(5, time.Minute),
		mw.BasicAuth(nil, mw.BasicAuthUsers(map[string]string{"admin": hash})),
	)
	secure.Get("/", func(c vayu.Ctx) error { return c.JSON(vayu.Map{"ok": true}) })

	log.Println("listening on :8087")
	log.Fatal(app.Listen(":8087"))
}
