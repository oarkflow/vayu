// MQTT broker + CoAP + DNS-over-HTTPS + stream echo, one app.
package main

import (
	"log"
	"net"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New(vayu.Config{StreamRequestBody: true})

	// Stream read -> stream write, chunk by chunk.
	app.Post("/echo-stream", func(c vayu.Ctx) error {
		buf := make([]byte, 4096)
		for {
			n, err := c.BodyReader().Read(buf)
			if n > 0 {
				if werr := c.WriteStream(buf[:n]); werr != nil {
					return werr
				}
			}
			if err != nil {
				break
			}
		}
		return c.EndStream()
	})

	// DNS-over-HTTPS: resolver receives/returns wire-format DNS.
	// (Demo resolver echoes the query; plug in a real upstream.)
	doh := app.DoHHandler(func(query []byte) []byte { return query })
	app.Get("/dns-query", doh)
	app.Post("/dns-query", doh)

	// Local MQTT demo on 127.0.0.1:1883. Anonymous access is explicit and
	// must not be copied to a publicly reachable listener.
	broker := vayu.NewMQTTBroker()
	broker.AllowAnonymous = true
	mqttLn, err := net.Listen("tcp", "127.0.0.1:1883")
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Println("mqtt :1883", broker.Serve(mqttLn)) }()

	// CoAP on UDP :5683.
	coapConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 5683})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		log.Println("coap :5683", vayu.ServeCoAP(coapConn, func(path string, payload []byte) []byte {
			return []byte("coap " + path + " " + string(payload))
		}))
	}()

	log.Println("http :8086 (POST /echo-stream, /dns-query), mqtt :1883, coap :5683")
	log.Fatal(app.Listen(":8086"))
}
