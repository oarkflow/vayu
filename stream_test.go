package vayu

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestStreamReadWrite(t *testing.T) {
	app := New(Config{Reactor: "goroutine", DisableStartupMessage: true, StreamRequestBody: true})
	app.Post("/echo-stream", func(c Ctx) error {
		// stream read -> stream write, chunk by chunk
		buf := make([]byte, 4)
		for {
			n, err := c.BodyReader().Read(buf)
			if n > 0 {
				_ = c.WriteStream(buf[:n])
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
		return c.EndStream()
	})
	go app.Listen("127.0.0.1:18093")
	defer app.Shutdown(nil)
	time.Sleep(200 * time.Millisecond)
	conn, err := net.Dial("tcp", "127.0.0.1:18093")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := strings.Repeat("stream-data-", 1000)
	fmt.Fprintf(conn, "POST /echo-stream HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(payload), payload)
	raw, _ := io.ReadAll(bufio.NewReader(conn))
	if !strings.Contains(string(raw), "Transfer-Encoding: chunked") {
		t.Fatalf("not chunked: %.200s", raw)
	}
	if strings.Count(string(raw), "stre") < 100 {
		t.Fatalf("payload missing: %.300s", raw)
	}
}
