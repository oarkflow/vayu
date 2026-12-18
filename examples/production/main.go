// Production wiring: graceful shutdown on SIGINT/SIGTERM, connection
// cap, timeouts, admin API behind auth, HTTP/1.1+2+3 on one app.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

func main() {
	app := vayu.New(vayu.Config{
		AppName:      "production-example",
		MaxConns:     10000,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
		AltSvc:       `h3=":8443"; ma=86400`,
	})
	app.Use(middlewares.Logger(), middlewares.Recover(), middlewares.RequestID(), middlewares.SecureHeaders())
	app.Get("/", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"status": "ok", "protocol": c.Protocol()})
	})
	app.Health("/healthz")
	app.MountAdminWithAuth("/admin", middlewares.AuthBearer(os.Getenv("ADMIN_TOKEN")))

	if err := app.StartHTTP3(":8443", "cert.pem", "key.pem"); err != nil {
		log.Printf("http3 disabled: %v", err)
	}
	go func() {
		if err := app.ListenTLS(":8443", "cert.pem", "key.pem"); err != nil {
			log.Fatal(err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := app.Shutdown(ctx); err != nil {
		log.Fatal(err)
	}
	log.Println("bye")
}
