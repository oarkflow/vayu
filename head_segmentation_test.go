package vayu

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Head lines must stay intact when the request arrives in many small TCP
// segments and a body follows later (bufio slides its buffer on refill).
func TestHeadSurvivesSegmentedArrival(t *testing.T) {
	app := New()
	app.Post("/items/:id", func(c Ctx) error {
		return c.JSON(Map{
			"id": c.Params("id"), "path": c.Path(), "q": c.Query("q"),
			"a": c.Get("X-First"), "b": c.Get("X-Second"), "c": c.Get("X-Third"),
			"body": string(c.Body()),
		})
	})
	base := startTestApp(t, app)
	pad := strings.Repeat("p", 3000) // push later reads through a buffer refill
	body := strings.Repeat("B", 6000)
	req := "POST /items/abc123?q=hello HTTP/1.1\r\nHost: x\r\n" +
		"X-First: first-value-" + pad + "\r\n" +
		"X-Second: second-value\r\n" +
		"X-Third: third-value-" + pad + "\r\n" +
		"Content-Length: " + itoa(len(body)) + "\r\n\r\n" + body
	for _, chunk := range []int{1, 7, 64, 1500} {
		conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for i := 0; i < len(req); i += chunk {
				end := i + chunk
				if end > len(req) {
					end = len(req)
				}
				conn.Write([]byte(req[i:end]))
				if chunk < 100 && i%350 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
		b, _ := io.ReadAll(resp.Body)
		conn.Close()
		got := string(b)
		for _, want := range []string{
			`"id":"abc123"`, `"path":"/items/abc123"`, `"q":"hello"`,
			`"a":"first-value-` + pad + `"`, `"b":"second-value"`, `"c":"third-value-` + pad + `"`,
			`"body":"` + body + `"`,
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("chunk %d: response missing %.60q\nstatus %d, got %.300s", chunk, want, resp.StatusCode, got)
			}
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
