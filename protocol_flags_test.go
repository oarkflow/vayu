package vayu

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestProtocolFlagsAndBannerURL(t *testing.T) {
	app := New(Config{
		AppName:          "proto-test",
		DisableHTTP2:     true,
		DisableWebSocket: true,
		DisableSSE:       true,
	})
	colored := app.Banner("[::]:8080")
	if !strings.Contains(colored, "\x1b[") {
		t.Fatalf("expected ANSI colors in banner, got:\n%s", colored)
	}

	t.Setenv("NO_COLOR", "1")
	banner := app.Banner("[::]:8080")
	if !strings.Contains(banner, "Local:     http://localhost:8080\n") {
		t.Fatalf("expected clean localhost URL in banner, got:\n%s", banner)
	}
	if !strings.Contains(banner, fmt.Sprintf("PID:       %d", os.Getpid())) {
		t.Fatalf("expected PID in banner, got:\n%s", banner)
	}
	if strings.Contains(banner, "[::]") {
		t.Fatalf("did not expect [::] in banner, got:\n%s", banner)
	}
	if !strings.Contains(banner, "Protocols: HTTP/1.1\n") {
		t.Fatalf("expected only HTTP/1.1 in banner, got:\n%s", banner)
	}

	app.EnableProtocol(HTTP2)
	app.EnableProtocol(HTTP3)
	app.DisableProtocol(HTTP1)
	banner2 := app.Banner("0.0.0.0:9090")
	if !strings.Contains(banner2, "Local:     http://localhost:9090\n") {
		t.Fatalf("expected http://localhost:9090, got:\n%s", banner2)
	}
	if !strings.Contains(banner2, "Protocols: HTTP/2, HTTP/3\n") {
		t.Fatalf("expected HTTP/2, HTTP/3, got:\n%s", banner2)
	}
}
