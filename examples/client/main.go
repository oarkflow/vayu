// Robust client: parallel requests, circuit breaker, retries, balancing.
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/oarkflow/vayu"
)

func main() {
	cl := vayu.NewClient(
		vayu.ClientMaxConcurrent(100),
		vayu.ClientCBThreshold(5),
		vayu.ClientRetries(3),
		vayu.ClientHedgeAfter(0), // set >0 to hedge idempotent requests
	)
	urls := []string{"https://example.com", "https://example.org"}
	reqs := make([]vayu.ClientRequest, len(urls))
	for i, u := range urls {
		reqs[i] = vayu.ClientRequest{Method: "GET", URL: u}
	}
	for _, r := range cl.DoAll(context.Background(), reqs) {
		fmt.Println(r.Index, r.Status, r.Err)
	}
	status, _, err := cl.DoBalanced("GET", urls, "/", nil)
	log.Println("balanced", status, err, "stats", cl.Stats.Requests.Load())
}
