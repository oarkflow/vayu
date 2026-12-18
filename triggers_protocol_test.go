package vayu

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubscribeEventWildcardAndUnsubscribe(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	var count atomic.Int64
	unsub := app.SubscribeEvent("*", func(c Ctx) error {
		if c.Var("event") == "order.paid" {
			count.Add(1)
		}
		return nil
	})
	app.EmitSync("order.paid", map[string]any{"id": 1})
	if got := count.Load(); got != 1 {
		t.Fatalf("expected count=1, got %d", got)
	}
	unsub()
	app.EmitSync("order.paid", map[string]any{"id": 2})
	if got := count.Load(); got != 1 {
		t.Fatalf("expected count=1 after unsub, got %d", got)
	}
}

func TestSSETriggerStreamsEventsAndUnsubscribes(t *testing.T) {
	app := New(Config{Reactor: "goroutine", DisableStartupMessage: true})
	app.SSETrigger("/events/stream", "*")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+ln.Addr().String()+"/events/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Wait briefly for SSE handler to subscribe, then emit event
	time.Sleep(30 * time.Millisecond)
	app.Emit("order.created", map[string]any{"id": "ord-42"})

	r := bufio.NewReader(resp.Body)
	var lines []string
	for i := 0; i < 6; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE failed: %v (got=%v)", err, lines)
		}
		lines = append(lines, line)
		if strings.Contains(line, "ord-42") {
			break
		}
	}
	joined := strings.Join(lines, "")
	if !strings.Contains(joined, "event: order.created") || !strings.Contains(joined, "ord-42") {
		t.Fatalf("unexpected SSE stream:\n%s", joined)
	}
}

func TestWSEventTriggerBidirectional(t *testing.T) {
	app := New(Config{Reactor: "goroutine", DisableStartupMessage: true})
	app.WSEventTrigger("/ws/events", "*")

	var gotClientEmit atomic.Bool
	app.OnEvent("client.hello", func(c Ctx) error {
		gotClientEmit.Store(true)
		return nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	_, _ = conn.Write([]byte("GET /ws/events HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"))

	br := bufio.NewReader(conn)
	var hdr strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		hdr.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	expectAccept := base64.StdEncoding.EncodeToString(h[:])
	if !strings.Contains(hdr.String(), expectAccept) {
		t.Fatalf("bad WS handshake:\n%s", hdr.String())
	}

	// Server -> WebSocket client event
	time.Sleep(30 * time.Millisecond)
	app.Emit("server.ping", map[string]any{"msg": "hi"})

	var fhdr [2]byte
	if _, err := io.ReadFull(br, fhdr[:]); err != nil {
		t.Fatal(err)
	}
	plen := int(fhdr[1] & 0x7f)
	payload := make([]byte, plen)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"event":"server.ping"`) {
		t.Fatalf("expected server.ping frame, got %q", string(payload))
	}

	// WebSocket client -> Server event (masked text frame)
	out := []byte(`{"event":"client.hello","data":{"ok":true}}`)
	mask := [4]byte{1, 2, 3, 4}
	frame := make([]byte, 2+4+len(out))
	frame[0] = 0x81
	frame[1] = 0x80 | byte(len(out))
	copy(frame[2:6], mask[:])
	for i, b := range out {
		frame[6+i] = b ^ mask[i%4]
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !gotClientEmit.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !gotClientEmit.Load() {
		t.Fatal("expected WSEventTrigger to emit client.hello")
	}
}

var _ = binary.BigEndian
