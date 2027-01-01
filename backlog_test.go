package vayu

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// Explicit backlog listener accepts and serves; burst dials queue
// instead of resetting (mechanism proof for the darwin somaxconn
// churn: backlog value reaches listen(2) via raw socket).
func TestListenBacklogBurst(t *testing.T) {
	ln, err := listenBacklog("127.0.0.1:0", 4096, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const n = 300
	conns := make([]net.Conn, 0, n)
	for i := 0; i < n; i++ {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial %d/%d: %v", i, n, err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		c.Close()
	}
	// Negative backlog = OS default path still works.
	ln2, err := listenBacklog("127.0.0.1:0", -1, false)
	if err != nil {
		t.Fatal(err)
	}
	ln2.Close()
	// App-level: Config.ListenBacklog/Acceptors honored end to end.
	app := New(Config{Reactor: "goroutine", ListenBacklog: 4096, Acceptors: 4, DisableStartupMessage: true})
	app.Get("/text", func(c Ctx) error { return c.SendString("ok") })
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown(t.Context())
	resp, err := net.Dial("tcp", app.Addr())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(resp, "GET /text HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	buf := make([]byte, 256)
	m, _ := resp.Read(buf)
	resp.Close()
	if m == 0 {
		t.Fatal("empty response")
	}
}
