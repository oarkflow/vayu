package vayu

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A client that trickles its request head must be cut off at
// ReadHeaderTimeout with a 408, not held for the idle timeout.
func TestSlowHeadersAreCutOff(t *testing.T) {
	app := New(Config{ReadHeaderTimeout: 300 * time.Millisecond, IdleTimeout: 30 * time.Second})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	base := startTestApp(t, app)
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n")) // head never completed
	go func() {
		for i := 0; i < 20; i++ {
			time.Sleep(100 * time.Millisecond)
			if _, err := conn.Write([]byte("X-A: b\r\n")); err != nil {
				return
			}
		}
	}()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, "408") {
		t.Fatalf("expected 408, got %q err=%v", line, err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("cut off after %v, want ~300ms", el)
	}
}

// Idle keep-alive connections and normal requests are unaffected.
func TestHeaderTimeoutDoesNotBreakKeepAlive(t *testing.T) {
	app := New(Config{ReadHeaderTimeout: 200 * time.Millisecond})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	base := startTestApp(t, app)
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i := 0; i < 3; i++ {
		conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			t.Fatalf("request %d: %q %v", i, line, err)
		}
		for { // drain headers and 2-byte body
			l, _ := br.ReadString('\n')
			if l == "\r\n" {
				break
			}
		}
		br.Discard(2)
		time.Sleep(400 * time.Millisecond) // idle longer than the header budget
	}
}

// A slow but steady upload must not be killed by the (head-only) header budget.
func TestSlowButSteadyBodySucceeds(t *testing.T) {
	app := New(Config{ReadHeaderTimeout: 300 * time.Millisecond})
	app.Post("/", func(c Ctx) error { return c.SendString(string(c.Body())) })
	base := startTestApp(t, app)
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\nConnection: close\r\n\r\n0123456789"))
	time.Sleep(700 * time.Millisecond) // longer than ReadHeaderTimeout
	conn.Write([]byte("abcdefghij"))
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	all, _ := io.ReadAll(conn)
	if !strings.Contains(string(all), "200") || !strings.Contains(string(all), "0123456789abcdefghij") {
		t.Fatalf("slow body upload failed: %q", all)
	}
}

// A body that stalls below the minimum rate is cut off with 408.
func TestBodyTrickleIsCutOff(t *testing.T) {
	old := bodyPaceGraceNS.Swap(int64(300 * time.Millisecond))
	defer bodyPaceGraceNS.Store(old)
	app := New(Config{MinBodyRate: 1 << 20})
	app.Post("/", func(c Ctx) error { return c.SendString("ok") })
	base := startTestApp(t, app)
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nabc"))
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	all, _ := io.ReadAll(conn)
	if !strings.Contains(string(all), "408") || time.Since(start) > 2*time.Second {
		t.Fatalf("stalled body not cut off promptly (%v): %q", time.Since(start), all)
	}
}
