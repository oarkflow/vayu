package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var echoBody = []byte(`{"name":"Ada Lovelace","email":"ada@example.com","age":36,"tags":["admin","member","verified"]}`)

type request struct {
	method string
	path   string
	body   []byte
}

var requests = []request{
	{method: http.MethodGet, path: "/text"},
	{method: http.MethodGet, path: "/json"},
	{method: http.MethodGet, path: "/users/42"},
	{method: http.MethodGet, path: "/json/large"},
	{method: http.MethodGet, path: "/query?q=vayu&page=2&limit=25"},
	{method: http.MethodPost, path: "/echo", body: echoBody},
}

func percentile(values []time.Duration, pct float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	index := int(float64(len(values)-1) * pct)
	return values[index]
}

func main() {
	baseURL := flag.String("url", "http://127.0.0.1:28081", "base URL")
	duration := flag.Duration("duration", 10*time.Second, "load duration")
	concurrency := flag.Int("concurrency", 50, "concurrent workers")
	flag.Parse()

	transport := &http.Transport{
		MaxIdleConns:        *concurrency * 4,
		MaxIdleConnsPerHost: *concurrency,
		MaxConnsPerHost:     *concurrency,
		DisableCompression:  true,
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	defer transport.CloseIdleConnections()

	deadline := time.Now().Add(*duration)
	var completed atomic.Uint64
	var errors atomic.Uint64
	var mu sync.Mutex
	latencies := make([]time.Duration, 0, 100000)

	var wg sync.WaitGroup
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			n := 0
			for time.Now().Before(deadline) {
				req := requests[n%len(requests)]
				n++
				start := time.Now()
				var resp *http.Response
				var err error
				if req.body != nil {
					resp, err = client.Post(*baseURL+req.path, "application/json", bytes.NewReader(req.body))
				} else {
					resp, err = client.Get(*baseURL + req.path)
				}
				if err != nil {
					errors.Add(1)
					continue
				}
				_, readErr := io.Copy(io.Discard, resp.Body)
				closeErr := resp.Body.Close()
				elapsed := time.Since(start)
				mu.Lock()
				latencies = append(latencies, elapsed)
				mu.Unlock()
				if readErr != nil || closeErr != nil || resp.StatusCode != http.StatusOK {
					errors.Add(1)
				}
				completed.Add(1)
			}
		}(i)
	}
	wg.Wait()

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	count := completed.Load()
	seconds := duration.Seconds()
	rps := float64(count) / seconds
	fmt.Printf("requests=%d errors=%d duration=%s rps=%.2f p50=%s p95=%s p99=%s max=%s\n",
		count,
		errors.Load(),
		duration,
		rps,
		percentile(latencies, 0.50),
		percentile(latencies, 0.95),
		percentile(latencies, 0.99),
		percentile(latencies, 1.00),
	)
}
