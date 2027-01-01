package vayu

import (
	"fmt"
	"sync"
)

// ---- Extensible transport ----
// Transport is the pluggable network engine. Built-ins: "epoll"
// (Linux default), "io_uring", "goroutine", "cells" (reuseport).
// Register custom transports (QUIC variants, in-memory, test,
// XDP, userspace TCP...) without touching core:
//
//	vayu.RegisterTransport(vayu.TransportFunc{"mytcp", func(app *vayu.App, addr string) error {...}})
//	app := vayu.New(vayu.Config{Transport: "mytcp"})
type Transport interface {
	Name() string
	// Serve starts listening on addr, dispatching into app.
	// Must return after listener is bound (non-blocking).
	Serve(app *App, addr string) error
}

type TransportFunc struct {
	TransportName string
	Fn            func(app *App, addr string) error
}

func (t TransportFunc) Name() string { return t.TransportName }
func (t TransportFunc) Serve(app *App, addr string) error {
	return t.Fn(app, addr)
}

var (
	transportsMu sync.RWMutex
	transports   = map[string]Transport{}
)

// RegisterTransport adds/replaces a transport by name. Panics
// while serving (registries frozen); register before Listen.
func RegisterTransport(t Transport) {
	panicIfFrozen("transport")
	transportsMu.Lock()
	defer transportsMu.Unlock()
	transports[t.Name()] = t
}

// Transports lists registered transport names.
func Transports() []string {
	transportsMu.RLock()
	defer transportsMu.RUnlock()
	names := make([]string, 0, len(transports))
	for n := range transports {
		names = append(names, n)
	}
	return names
}

func lookupTransport(name string) (Transport, bool) {
	transportsMu.RLock()
	defer transportsMu.RUnlock()
	t, ok := transports[name]
	return t, ok
}

func init() {
	RegisterTransport(TransportFunc{"goroutine", func(app *App, addr string) error {
		if n := app.cellCount(); n > 1 {
			if err := app.startCells(addr, n); err == nil {
				return nil
			}
		}
		ln, err := app.listenTCP(addr)
		if err != nil {
			return err
		}
		app.registerListener(ln)
		app.startAcceptors(ln, nil)
		signalUpgradeReady()
		return nil
	}})
	RegisterTransport(TransportFunc{"epoll", func(app *App, addr string) error {
		return app.startEpoll(addr)
	}})
	RegisterTransport(TransportFunc{"io_uring", func(app *App, addr string) error {
		return app.startIOUring(addr)
	}})
	RegisterTransport(TransportFunc{"cells", func(app *App, addr string) error {
		n := app.cellCount()
		if n <= 1 {
			n = 4
		}
		return app.startCells(addr, n)
	}})
	// In-memory transport for tests/embedding: no sockets.
	RegisterTransport(TransportFunc{"memory", func(app *App, addr string) error {
		app.mu.Lock()
		app.addr = addr
		app.mu.Unlock()
		return nil
	}})
}

var _ = fmt.Sprint
