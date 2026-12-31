package vayu

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMaxConnsPerIP(t *testing.T) {
	app := New(Config{MaxConnsPerIP: 2})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	base := startTestApp(t, app)
	addr := strings.TrimPrefix(base, "http://")
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(100 * time.Millisecond)
	c3, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, _ := bufio.NewReader(c3).ReadString('\n')
	if !strings.Contains(line, "503") {
		t.Fatalf("third connection from same IP should be shed, got %q", line)
	}
	if app.RejectedConns() < 1 {
		t.Fatal("rejection not counted")
	}
	// Releasing a slot admits a new connection.
	held[0].Close()
	time.Sleep(200 * time.Millisecond)
	c4, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	c4.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	c4.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, _ = bufio.NewReader(c4).ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("slot not released: %q", line)
	}
}

// Hardening is opt-in: a plain Config keeps every defensive limit off, and
// Hardened switches the whole profile on without overriding explicit values.
func TestHardeningIsOptIn(t *testing.T) {
	var plain Config
	plain.defaults()
	if plain.MaxConns != 0 || plain.ReadHeaderTimeout != 0 || plain.MinBodyRate != 0 ||
		plain.HTTP2MaxControlFramesPerSec != 0 || plain.HTTP2MaxResetsPerSec != 0 ||
		plain.QUICMaxConns != 0 || plain.QUICMaxInflight != 0 || plain.WebSocketCheckOrigin {
		t.Fatalf("plain config enables hardening: %+v", plain)
	}
	h := Config{Hardened: true, MaxConns: -1, MinBodyRate: 4096}
	h.defaults()
	if h.ReadHeaderTimeout != 10*time.Second || h.HTTP2MaxResetsPerSec != 200 ||
		h.QUICMaxConns != 10000 || !h.WebSocketCheckOrigin {
		t.Fatalf("Hardened did not apply defaults: %+v", h)
	}
	if h.MaxConns != -1 || h.MinBodyRate != 4096 {
		t.Fatalf("Hardened overrode explicit values: %+v", h)
	}
}

// A Hardened app serves normally and enforces the origin check it switched on.
func TestHardenedAppServesAndEnforces(t *testing.T) {
	// Hardened is fail-closed: it needs a registered hardener (the mw
	// import in real apps), a >=32-byte secret, and plain-HTTP
	// acknowledgement. Register a no-op hardener for this test.
	prev := hardenerFn
	hardenerFn = func(a *App, secret string) {}
	defer func() { hardenerFn = prev }()
	app := New(Config{Hardened: true, AllowPlainHTTP: true,
		AuthSecret: "0123456789abcdef0123456789abcdef"})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	app.Get("/ws", func(c Ctx) error { _, err := c.WebSocket(); return err })
	base := startTestApp(t, app)
	if line := wsHandshake(t, base, "https://evil.example"); !strings.Contains(line, "403") {
		t.Fatalf("hardened app accepted a cross-origin upgrade: %q", line)
	}
	c, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("hardened app request: %q", line)
	}
}

// Without Hardened, the same cross-origin upgrade is allowed (opt-in check).
func TestPlainAppSkipsOriginCheck(t *testing.T) {
	app := New(Config{})
	app.Get("/ws", func(c Ctx) error { _, err := c.WebSocket(); return err })
	base := startTestApp(t, app)
	if line := wsHandshake(t, base, "https://evil.example"); !strings.Contains(line, "101") {
		t.Fatalf("plain app should not check origin: %q", line)
	}
}
