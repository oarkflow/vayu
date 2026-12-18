package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
)

func TestExampleClientSmoke(t *testing.T) {
	server := func(body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		}))
	}
	primary, secondary := server("primary"), server("secondary")
	defer primary.Close()
	defer secondary.Close()

	client := vayu.NewClient(
		vayu.ClientAllowPrivate(true), vayu.ClientMaxConcurrent(2),
		vayu.ClientRetries(0), vayu.ClientTimeout(time.Second),
	)

	results := client.DoAll(context.Background(), []vayu.ClientRequest{
		{Method: http.MethodGet, URL: primary.URL},
		{Method: http.MethodGet, URL: secondary.URL},
	})
	for i, want := range []string{"primary", "secondary"} {
		if results[i].Err != nil || results[i].Status != http.StatusOK || string(results[i].Body) != want {
			t.Fatalf("DoAll result %d = status %d body %q err %v; want 200 %q", i, results[i].Status, results[i].Body, results[i].Err, want)
		}
	}

	status, body, err := client.DoBalanced(http.MethodGet, []string{primary.URL, secondary.URL}, "/", nil)
	if err != nil || status != http.StatusOK || !(strings.Contains(string(body), "primary") || strings.Contains(string(body), "secondary")) {
		t.Fatalf("DoBalanced = status %d body %q err %v", status, body, err)
	}

	guarded := vayu.NewClient(vayu.ClientRetries(0))
	if _, _, err := guarded.Get(primary.URL); err == nil || !strings.Contains(err.Error(), "ssrf") {
		t.Fatalf("private-address request error = %v; want SSRF rejection", err)
	}
}
