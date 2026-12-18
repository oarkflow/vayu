// Raw TCP + UDP alongside HTTP, one app.
package main

import (
	"log"
	"net"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New()
	app.Get("/", func(c vayu.Ctx) error { return c.SendString("http ok; tcp :9000, udp :9001") })
	app.TCP(":9000", func(conn *vayu.TCPConn) error {
		_ = conn.WriteLine("hello from vayu tcp - send lines, I echo")
		for {
			line, err := conn.ReadLine()
			if err != nil {
				return nil
			}
			if err := conn.WriteLine("echo: " + line); err != nil {
				return nil
			}
		}
	})
	app.UDP(":9001", func(conn *net.UDPConn, addr *net.UDPAddr, data []byte) {
		_, _ = conn.WriteToUDP(append([]byte("echo: "), data...), addr)
	})
	log.Println("http :8085 tcp :9000 udp :9001")
	log.Fatal(app.Listen(":8085"))
}
