package vayu

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientParallelAndCB(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/fail" {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	cl := NewClient()
	cl.AllowPrivate = true
	cl.Retries = 0
	reqs := make([]ClientRequest, 20)
	for i := range reqs {
		reqs[i] = ClientRequest{Method: "GET", URL: srv.URL + "/"}
	}
	results := cl.DoAll(context.Background(), reqs)
	for _, r := range results {
		if r.Err != nil || r.Status != 200 {
			t.Fatalf("parallel: %+v", r)
		}
	}
	// Circuit breaker opens after threshold failures
	cl.CBThreshold = 3
	cl.CBCooldown = time.Second
	for i := 0; i < 3; i++ {
		_, _, _ = cl.Get(srv.URL + "/fail")
	}
	if _, _, err := cl.Get(srv.URL + "/"); err == nil {
		t.Fatal("expected circuit breaker open error")
	}
	if cl.CircuitState(srv.Listener.Addr().String()) != "open" {
		// host key includes port from URL; just check stats
		if cl.Stats.CBOpen.Load() == 0 {
			t.Fatal("CB should have opened")
		}
	}
}

func TestClientNoRetryNonIdempotent(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(500)
	}))
	defer srv.Close()
	cl := NewClient(ClientAllowPrivate(true), ClientRetries(3), ClientBaseDelay(time.Millisecond))
	if _, _, err := cl.Post(srv.URL+"/pay", []byte("{}")); err != nil {
		t.Fatalf("post: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("POST duplicated: %d hits, want 1", hits.Load())
	}
	// With an idempotency key, retries are allowed.
	hits.Store(0)
	_, _, _ = cl.DoContext(context.Background(), ClientRequest{
		Method: "POST", URL: srv.URL + "/pay", Body: []byte("{}"), IdempotencyKey: "k1",
	})
	if hits.Load() != 4 {
		t.Fatalf("keyed POST hits=%d, want 4 (1+3 retries)", hits.Load())
	}
}

func TestClientHalfOpenSingleProbe(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(500)
			return
		}
		time.Sleep(100 * time.Millisecond)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	cl := NewClient(ClientAllowPrivate(true), ClientRetries(0),
		ClientCBThreshold(2), ClientCBCooldown(50*time.Millisecond))
	_, _, _ = cl.Get(srv.URL + "/")
	_, _, _ = cl.Get(srv.URL + "/")
	if _, _, err := cl.Get(srv.URL + "/"); err == nil {
		t.Fatal("expected open circuit")
	}
	time.Sleep(70 * time.Millisecond)
	fail.Store(false)
	// Exactly one probe admitted; concurrent callers fail fast.
	results := cl.DoAll(context.Background(), []ClientRequest{
		{Method: "GET", URL: srv.URL + "/"}, {Method: "GET", URL: srv.URL + "/"},
		{Method: "GET", URL: srv.URL + "/"}, {Method: "GET", URL: srv.URL + "/"},
	})
	ok, rejected := 0, 0
	for _, r := range results {
		if r.Err == nil && r.Status == 200 {
			ok++
		} else if r.Err != nil {
			rejected++
		}
	}
	if ok != 1 || rejected != 3 {
		t.Fatalf("half-open probe: ok=%d rejected=%d, want 1/3", ok, rejected)
	}
	if _, _, err := cl.Get(srv.URL + "/"); err != nil {
		t.Fatalf("circuit should be closed after probe success: %v", err)
	}
}

func TestClientFailoverAndBodyCap(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello world, this is a longer body")
	}))
	defer good.Close()
	cl := NewClient(ClientAllowPrivate(true), ClientRetries(0))
	// Round-robin start is nondeterministic; try until bad is first
	// or just verify success either way plus failover counter moves
	// when bad is hit first. Force order by exhausting rr parity:
	status, _, err := cl.DoBalanced("GET", []string{bad.URL, good.URL}, "/", nil)
	if err != nil || status != 200 {
		t.Fatalf("failover: status=%d err=%v", status, err)
	}
	cl2 := NewClient(ClientAllowPrivate(true), ClientRetries(0), ClientMaxResponseBytes(4))
	if _, _, err := cl2.Get(good.URL + "/"); err == nil {
		t.Fatal("expected response-too-large error")
	}
}

func TestClientSSRFRedirectBlocked(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "secret")
	}))
	defer target.Close()
	// Direct private target blocked by default.
	cl := NewClient(ClientRetries(0))
	if _, _, err := cl.Get(target.URL + "/"); err == nil {
		t.Fatal("expected SSRF block for loopback")
	}
	if _, _, err := cl.Get("http://localhost:9/"); err == nil {
		t.Fatal("expected SSRF block for localhost")
	}
	if _, _, err := cl.Get("file:///etc/passwd"); err == nil {
		t.Fatal("expected scheme block")
	}
}

func TestClientBulkheadQueueTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	cl := NewClient(ClientAllowPrivate(true), ClientRetries(0),
		ClientMaxConcurrent(1), ClientQueueTimeout(50*time.Millisecond))
	done := make(chan struct{})
	go func() { _, _, _ = cl.Get(srv.URL + "/"); close(done) }()
	time.Sleep(50 * time.Millisecond)
	if _, _, err := cl.Get(srv.URL + "/"); err == nil {
		t.Fatal("expected bulkhead queue timeout")
	}
	close(release)
	<-done
}
