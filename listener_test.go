package vayu

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnixListenerAndProxyProtocol(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "vayu-sock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "vayu.sock")
	app := New()
	app.Get("/ping", func(c Ctx) error {
		return c.SendString("pong:" + c.RemoteIP())
	})
	if err := app.StartUnix(sock, 0600); err != nil {
		t.Fatalf("StartUnix: %v", err)
	}
	defer func() { _ = app.Shutdown(context.Background()) }()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
	}
	resp, err := client.Get("http://unix/ping")
	if err != nil {
		t.Fatalf("unix GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("unix status = %d", resp.StatusCode)
	}

	// PROXY protocol v1 test
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pln := ProxyProtocolListener(ln)
	pApp := New()
	pApp.Get("/ip", func(c Ctx) error { return c.SendString(c.RemoteIP()) })
	if err := pApp.ServeListener(pln); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pApp.Shutdown(context.Background()) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("PROXY TCP4 203.0.113.42 127.0.0.1 54321 80\r\nGET /ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(conn)
	if !strings.Contains(buf.String(), "203.0.113.42") {
		t.Fatalf("PROXY v1 expected 203.0.113.42 in response, got:\n%s", buf.String())
	}

	// PROXY protocol v2 test
	conn2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	var v2 bytes.Buffer
	v2.Write(proxyV2Sig)
	v2.WriteByte(0x21) // v2 PROXY
	v2.WriteByte(0x11) // TCP4
	_ = binary.Write(&v2, binary.BigEndian, uint16(12))
	v2.Write([]byte{198, 51, 100, 9}) // src IP
	v2.Write([]byte{127, 0, 0, 1})    // dst IP
	_ = binary.Write(&v2, binary.BigEndian, uint16(44444))
	_ = binary.Write(&v2, binary.BigEndian, uint16(80))
	v2.WriteString("GET /ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	_, _ = conn2.Write(v2.Bytes())
	buf.Reset()
	_, _ = buf.ReadFrom(conn2)
	if !strings.Contains(buf.String(), "198.51.100.9") {
		t.Fatalf("PROXY v2 expected 198.51.100.9 in response, got:\n%s", buf.String())
	}
}

func TestWatchConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg.json")
	if err := os.WriteFile(path, []byte(`{"v":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reloaded := make(chan string, 1)
	go func() {
		_ = WatchConfigFile(ctx, path, 10*time.Millisecond, func(data []byte) error {
			reloaded <- string(data)
			return nil
		})
	}()
	time.Sleep(30 * time.Millisecond)
	if err := os.WriteFile(path, []byte(`{"v":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-reloaded:
		if got != `{"v":2}` {
			t.Fatalf("unexpected reload data: %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for WatchConfigFile reload")
	}
}
