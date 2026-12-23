package middlewares

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/timeout"
)

// A handler that outlives its timeout must never observe another
// request's bytes (read-buffer aliasing) or race with the server.
func TestTimeoutAbandonedHandlerIsolated(t *testing.T) {
	app := vayu.New()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var bad []string
	app.Use(timeout.New(20 * time.Millisecond))
	app.Get("/slow/:id", func(c vayu.Ctx) error {
		id, path, ua := c.Params("id"), c.Path(), c.Get("X-Tag")
		wg.Add(1)
		defer wg.Done()
		time.Sleep(80 * time.Millisecond)
		// After the timeout the connection has served more requests.
		if c.Params("id") != id || c.Path() != path || c.Get("X-Tag") != ua {
			mu.Lock()
			bad = append(bad, fmt.Sprintf("%s/%s/%s -> %s/%s/%s", id, path, ua, c.Params("id"), c.Path(), c.Get("X-Tag")))
			mu.Unlock()
		}
		_ = c.SendString("late")
		return nil
	})
	app.Get("/fast/:id", func(c vayu.Ctx) error { return c.SendString("ok") })
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Shutdown(nil) })

	conn, err := net.Dial("tcp", app.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := 0; i < 5; i++ {
		fmt.Fprintf(conn, "GET /slow/aaaaaaaa%d HTTP/1.1\r\nHost: x\r\nX-Tag: tag-slow-%d\r\n\r\n", i, i)
		fmt.Fprintf(conn, "GET /fast/zzzzzzzzzzzz%d HTTP/1.1\r\nHost: x\r\nX-Tag: tag-fast-%d\r\n\r\n", i, i)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64<<10)
	var got strings.Builder
	for { // read until the server closes the connection
		n, err := conn.Read(buf)
		got.Write(buf[:n])
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("connection stayed open after a timeout: %q", got.String())
			}
			break
		}
	}
	if strings.Count(got.String(), "HTTP/1.1") != 1 || !strings.Contains(got.String(), "Connection: close") {
		t.Fatalf("expected one 504 with Connection: close, got %q", got.String())
	}
	if !strings.Contains(got.String(), " 504 ") {
		t.Fatalf("expected a 504, got %q", got.String())
	}
	time.Sleep(150 * time.Millisecond)
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(bad) > 0 {
		t.Fatalf("abandoned handler saw mutated request data: %v", bad)
	}
	_ = http.StatusOK
}
