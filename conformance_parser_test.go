package vayu

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

func TestParserSmugglingCorpus(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Post("/", func(c Ctx) error { return c.SendString("ok") })
	bad := []string{
		"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
		"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n",
		"GET / HTTP/1.1\r\nBadHeaderLine\r\n\r\n",
	}
	for _, raw := range bad {
		br := bufio.NewReader(strings.NewReader(raw))
		c1, _ := net.Pipe()
		_, _, err := app.readRequest(c1, br)
		if err == nil {
			t.Fatalf("accepted smuggling input: %q", raw[:40])
		}
	}
}
