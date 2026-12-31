package vayu

import (
	"bufio"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// An oversized frame must end the connection instead of being buffered.
func TestWebSocketMaxMessageEnforced(t *testing.T) {
	app := New(Config{WebSocketMaxMessageBytes: 1024})
	got := make(chan error, 1)
	app.Get("/ws", func(c Ctx) error {
		ws, err := c.WebSocket()
		if err != nil {
			return err
		}
		_, _, err = ws.ReadMessage()
		got <- err
		return nil
	})
	base := startTestApp(t, app)
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"))
	br := bufio.NewReader(conn)
	if line, _ := br.ReadString('\n'); !strings.Contains(line, "101") {
		t.Fatalf("handshake: %q", line)
	}
	// Masked binary frame declaring 1 MiB, with only the header sent.
	hdr := []byte{0x82, 0x80 | 127}
	hdr = binary.BigEndian.AppendUint64(hdr, 1<<20)
	hdr = append(hdr, 1, 2, 3, 4)
	conn.Write(hdr)
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("oversized frame accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server kept waiting for an oversized frame")
	}
}

func wsHandshake(t *testing.T, base, origin string) string {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := "GET /ws HTTP/1.1\r\nHost: app.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
	if origin != "" {
		req += "Origin: " + origin + "\r\n"
	}
	conn.Write([]byte(req + "\r\n"))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	return line
}

func TestWebSocketOriginCheck(t *testing.T) {
	app := New(Config{WebSocketAllowedOrigins: []string{"https://partner.example"}})
	app.Get("/ws", func(c Ctx) error {
		_, err := c.WebSocket()
		return err
	})
	base := startTestApp(t, app)
	cases := []struct {
		origin string
		ok     bool
	}{
		{"", true},                        // non-browser client
		{"http://app.example", true},      // same host
		{"https://partner.example", true}, // allow-listed
		{"https://evil.example", false},   // cross-site hijack attempt
		{"null", false},
	}
	for _, tc := range cases {
		line := wsHandshake(t, base, tc.origin)
		if tc.ok && !strings.Contains(line, "101") {
			t.Errorf("origin %q should upgrade, got %q", tc.origin, line)
		}
		if !tc.ok && !strings.Contains(line, "403") {
			t.Errorf("origin %q should be 403, got %q", tc.origin, line)
		}
	}
}

func TestH3EarlySafe(t *testing.T) {
	// Kavach: method alone never makes 0-RTT early data safe; the
	// per-route ReplaySafe policy decides (see proof_test.go).
	for _, m := range []string{"GET", "head", "QUERY", "POST", "PUT", "DELETE", "CONNECT"} {
		if h3EarlySafe(m) {
			t.Errorf("h3EarlySafe(%s) must fail closed", m)
		}
	}
}
