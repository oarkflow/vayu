// Exchange kernel example: one handler serves HTTP, MQTT and CoAP
// through the same pipeline (middleware, principal, errors).
package main

import (
	"context"
	"io"
	"log"
	"net"
	"time"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New(vayu.Config{
		AppName:   "exchange",
		Protocols: vayu.HTTP1 | vayu.HTTP2 | vayu.MQTTProto | vayu.CoAPProto,
	})

	// Named middleware with a declared ordering constraint,
	// validated at startup.
	vayu.RegisterMiddlewareMeta(vayu.MiddlewareMeta{Name: "auth", After: []string{"logger"}})
	app.UseNamed("logger", func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			log.Printf("%s %s %s principal=%s", c.Protocol(), c.Operation(), c.Target(), c.Principal().ID)
			return next(c)
		}
	})
	app.UseNamed("auth", func(next vayu.Handler) vayu.Handler { return next })

	// One handler, every protocol.
	ingest := func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{
			"protocol": c.Protocol(), "operation": c.Operation(),
			"target": c.Target(), "body": string(c.Body()),
		})
	}
	app.Post("/sensors/temp", ingest)
	app.CoAP("POST", "/sensors/temp", ingest)
	app.MQTTTopic("sensors/+/temp", ingest)

	// Per-route streaming upload (no global StreamRequestBody).
	app.Post("/upload", func(c vayu.Ctx) error {
		n, err := io.Copy(io.Discard, c.BodyReader())
		if err != nil {
			return err
		}
		return c.JSON(vayu.Map{"bytes": n})
	}).Streaming().Require(vayu.CapStreaming)

	// Capability requirement checked at startup.
	app.Get("/retained", func(c vayu.Ctx) error { return c.SendString("ok") }).
		Require(vayu.CapRetained)

	if err := app.ValidateArchitecture(); err != nil {
		log.Fatal(err)
	}

	// Local anonymous MQTT demo; use Auth plus TLS before exposing a listener.
	app.MQTTBroker().AllowAnonymous = true
	mqttLn, err := net.Listen("tcp", "127.0.0.1:1883")
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Println("mqtt :1883", app.ServeMQTTListener(mqttLn)) }()

	coapAddr, _ := net.ResolveUDPAddr("udp", ":5683")
	coapConn, err := net.ListenUDP("udp", coapAddr)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		log.Println("coap :5683", app.ServeCoAPApp(context.Background(), coapConn))
	}()

	// Custom protocol adapter SDK: dispatch any exchange directly.
	resp := app.DispatchExchange(context.Background(), vayu.ExchangeRequest{
		Protocol: "custom", Operation: "POST", Target: "/sensors/temp",
		Body: []byte("21.5"), Principal: vayu.Principal{ID: "demo", Authenticated: true},
	})
	log.Printf("custom exchange: %d %s", resp.Status, resp.Body)

	_ = time.Second
	log.Fatal(app.Listen(":8080"))
}
