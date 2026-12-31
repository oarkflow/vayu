// Performance profile vs hardened profile.
//
// Run: go run ./examples/hardened            (lean, no defensive limits)
//
//	go run ./examples/hardened -hardened  (all network limits on)
//	go run ./examples/hardened -hardened -no-conn-cap
//
// Metrics are opt-in too: with -metrics the server exposes /metrics, without it
// the event counters cost nothing.
package main

import (
	"flag"
	"log"
	"time"

	"github.com/oarkflow/vayu"
	_ "github.com/oarkflow/vayu/mw" // registers the hardener; Hardened refuses to start without it
)

func main() {
	hardened := flag.Bool("hardened", false, "enable the full defensive profile")
	noConnCap := flag.Bool("no-conn-cap", false, "under -hardened, switch the connection cap back off")
	metrics := flag.Bool("metrics", false, "mount /metrics")
	flag.Parse()

	// This example is about network limits, not auth, so it uses the
	// explicit HardenedNoAuth opt-out (loud warning at startup) and
	// acknowledges plain HTTP for local use. A real hardened app
	// sets AuthSecret (>= 32 bytes) and serves TLS instead.
	cfg := vayu.Config{Hardened: *hardened, HardenedNoAuth: true,
		AllowPlainHTTP: true, DisableStartupMessage: true}
	if *noConnCap {
		cfg.MaxConns = -1 // an explicit negative value wins over Hardened
	}
	if *hardened {
		cfg.MaxConnsPerIP = 200 // extra, not part of the default profile
		cfg.ReadHeaderTimeout = 5 * time.Second
	}
	app := vayu.New(cfg)
	if *metrics {
		app.MountMetrics("/metrics")
	}
	app.Get("/", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"hardened": *hardened})
	})
	log.Println("listening on :8090, hardened =", *hardened)
	log.Fatal(app.Listen(":8090"))
}
