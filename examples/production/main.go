// Production wiring: graceful shutdown on SIGINT/SIGTERM, connection
// cap, timeouts, admin API behind auth, HTTP/1.1+2+3 on one app.
//
// Configuration via environment (all honored, defaults shown):
//
//	VAYU_ADDR=:8443        listen address for HTTPS (TCP) and HTTP/3 (UDP)
//	TLS_CERT=cert.pem      TLS certificate file
//	TLS_KEY=key.pem        TLS private key file
//	ADMIN_TOKEN=...        bearer token for /admin
//
// Generate a dev certificate with:
//
//	openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj /CN=localhost
package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := envOr("VAYU_ADDR", ":8443")
	certFile := envOr("TLS_CERT", "cert.pem")
	keyFile := envOr("TLS_KEY", "key.pem")
	for _, f := range []string{certFile, keyFile} {
		if _, err := os.Stat(f); err != nil {
			log.Fatalf("TLS file %s not readable (%v). Generate a dev cert:\n"+
				"  openssl req -x509 -newkey rsa:2048 -keyout %s -out %s -days 365 -nodes -subj /CN=localhost\n"+
				"or point TLS_CERT/TLS_KEY at real certificate files.", f, err, keyFile, certFile)
		}
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8443"
	}
	app := vayu.New(vayu.Config{
		AppName:      "production-example",
		MaxConns:     10000,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
		AltSvc:       `h3=":` + port + `"; ma=86400`,
	})
	app.Use(mw.Logger(), mw.Recover(), mw.RequestID(), mw.SecureHeaders())
	app.Get("/", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"status": "ok", "protocol": c.Protocol()})
	})
	app.Health("/healthz")
	app.MountAdminWithAuth("/admin", mw.AuthBearer(os.Getenv("ADMIN_TOKEN")))

	if err := app.StartHTTP3(addr, certFile, keyFile); err != nil {
		log.Printf("http3 disabled: %v", err)
	}
	go func() {
		if err := app.ListenTLS(addr, certFile, keyFile); err != nil {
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
