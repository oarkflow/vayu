package main

import (
	"log"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New()
	app.CoAP("GET", "/temp", func(c vayu.Ctx) error {
		return c.SendString("21.5")
	})
	log.Fatal(app.ServeCoAPDTLSAddr(":5684", vayu.DTLSConfig{
		Identity: "device-1",
		Key:      []byte("0123456789abcdef"),
	}))
}
