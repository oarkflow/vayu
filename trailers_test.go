package vayu

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func trailerApp() *App {
	app := New()
	app.Post("/t", func(c Ctx) error {
		return c.JSON(Map{
			"body": string(c.Body()),
			"sum":  c.RequestTrailer("X-Checksum"),
			"auth": c.RequestTrailer("Authorization"),
			"len":  c.RequestTrailer("Content-Length"),
		})
	})
	return app
}

func rawHTTP1(t *testing.T, base, req string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte(req))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestHTTP1ChunkedRequestTrailers(t *testing.T) {
	base := startTestApp(t, trailerApp())
	status, body := rawHTTP1(t, base, "POST /t HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nConnection: close\r\n\r\n"+
		"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: abc123\r\nAuthorization: Bearer smuggled\r\nContent-Length: 999\r\n\r\n")
	if status != 200 || !strings.Contains(body, `"sum":"abc123"`) || !strings.Contains(body, `"body":"hello world"`) {
		t.Fatalf("trailer not surfaced: %d %s", status, body)
	}
	if strings.Contains(body, "smuggled") || strings.Contains(body, `"len":"999"`) {
		t.Fatalf("forbidden trailer fields must be dropped: %s", body)
	}
}

func TestHTTP1ChunkedFraming(t *testing.T) {
	base := startTestApp(t, trailerApp())
	// Garbage where the CRLF after chunk data must be.
	if status, _ := rawHTTP1(t, base, "POST /t HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhelloXX\r\n0\r\n\r\n"); status != 400 {
		t.Errorf("bad chunk terminator: %d", status)
	}
	// Endless trailers are capped.
	var b strings.Builder
	b.WriteString("POST /t HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n")
	for i := 0; i < 200; i++ {
		b.WriteString("X-T: v\r\n")
	}
	b.WriteString("\r\n")
	if status, _ := rawHTTP1(t, base, b.String()); status != 431 {
		t.Errorf("trailer flood: %d", status)
	}
}

func TestHTTP2RequestTrailers(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Post("/t", func(c Ctx) error {
			return c.SendString(string(c.Body()) + "|" + c.RequestTrailer("x-checksum") + "|" + c.RequestTrailer("authorization"))
		})
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x4, 1, h2ReqHeaders("POST", "/t")) // END_HEADERS, body follows
	c.writeFrame(h2Data, 0, 1, []byte("payload"))
	trailers := append(h2Lit("x-checksum", "deadbeef"), h2Lit("authorization", "Bearer smuggled")...)
	c.writeFrame(h2Headers, 0x5, 1, trailers) // END_STREAM | END_HEADERS
	frames := c.readUntil(3*time.Second, func(f h2Frame) bool { return f.typ == h2Data && f.streamID == 1 })
	d := findFrame(frames, h2Data, 1)
	if d == nil || string(d.payload) != "payload|deadbeef|" {
		t.Fatalf("h2 trailers: %+v", frames)
	}
}
