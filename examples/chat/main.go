// WebSocket chat (echo/broadcast) + SSE live feed example.
package main

import (
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

func main() {
	app := vayu.New()
	app.Use(middlewares.Logger(), middlewares.Recover())

	var mu sync.Mutex
	clients := map[*vayu.WSConn]bool{}
	app.WS("/chat", func(c vayu.Ctx) error {
		ws, err := c.WebSocket()
		if err != nil {
			return err
		}
		mu.Lock()
		clients[ws] = true
		mu.Unlock()
		defer func() { mu.Lock(); delete(clients, ws); mu.Unlock(); ws.Close() }()
		_ = ws.WriteText("welcome to vayu chat")
		for {
			typ, msg, err := ws.ReadMessage()
			if err != nil {
				return nil
			}
			mu.Lock()
			for cl := range clients {
				_ = cl.WriteMessage(typ, msg)
			}
			mu.Unlock()
		}
	})

	app.SSE("/events", func(c vayu.Ctx) error {
		for i := 0; i < 10; i++ {
			if err := c.SSEvent("tick", vayu.Map{"i": i, "time": time.Now().Format(time.RFC3339)}); err != nil {
				return nil
			}
			time.Sleep(time.Second)
		}
		return nil
	})
	app.Get("/", func(c vayu.Ctx) error {
		return c.HTML(fmt.Sprintf("<h1>Vayu chat</h1><p>WS /chat · SSE /events</p>"))
	})
	log.Println("chat on :8082")
	log.Fatal(app.Listen(":8082"))
}
