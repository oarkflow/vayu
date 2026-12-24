// signed-sessions: replay-protected request signatures and sessions with
// an absolute TTL (v7.2.0).
//
//	go run .            start the server on :8088
//	go run . -client    send signed requests to a running server and
//	                    verify accept / tamper / replay / stale outcomes
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/httpsignature"
)

const (
	addr   = "127.0.0.1:8088"
	secret = "demo-signing-secret"
)

func main() {
	client := flag.Bool("client", false, "run the signed-request client against a running server")
	flag.Parse()
	if *client {
		os.Exit(runClient())
	}

	app := vayu.New(vayu.Config{AppName: "signed-sessions"})

	// Extended signature: METHOD path timestamp nonce body-digest.
	// Nonces are remembered, so a captured request cannot be replayed.
	hook := app.Group("/webhook")
	hook.Use(httpsignature.NewWithConfig(httpsignature.Config{
		Secret:            secret,
		RequireTimestamp:  true,
		RequireNonce:      true,
		RequireBodyDigest: true,
		MaxSkew:           time.Minute,
	}))
	hook.Post("/", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"accepted": true, "bytes": len(c.Body())})
	})

	// Sessions with an absolute 3s TTL: Rolling extends idle time but can
	// never push the session past created+TTL, and expired ids are deleted.
	app.Use(app.Sessions(vayu.SessionConfig{TTL: 3 * time.Second, Rolling: true}))
	app.Get("/visits", func(c vayu.Ctx) error {
		s := c.Sess()
		n, _ := s.Get("n").(float64)
		if n == 0 {
			if i, ok := s.Get("n").(int); ok {
				n = float64(i)
			}
		}
		n++
		s.Set("n", int(n))
		return c.JSON(vayu.Map{"visits": int(n)})
	})

	log.Println("listening on", addr)
	log.Fatal(app.Listen(addr))
}

func post(ts int64, nonce string, signBody, sendBody []byte) int {
	path := "/webhook/"
	sig, digest := httpsignature.SignRequestExtended(secret, "POST", path, ts, nonce, signBody)
	url := "http://" + addr + path
	req, _ := http.NewRequest("POST", url, bytes.NewReader(sendBody))
	req.Header.Set("Signature", sig)
	req.Header.Set("X-Signature-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Signature-Nonce", nonce)
	req.Header.Set("X-Body-Digest", digest)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL request:", err)
		return -1
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func runClient() int {
	now := time.Now().Unix()
	nonce := "n-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	body := []byte(`{"event":"ping"}`)
	failed := false
	check := func(name string, got, want int) {
		if got != want {
			fmt.Printf("FAIL %s: got %d want %d\n", name, got, want)
			failed = true
			return
		}
		fmt.Printf("PASS %s -> HTTP %d\n", name, got)
	}
	check("valid signature", post(now, nonce, body, body), 200)
	check("replayed nonce", post(now, nonce, body, body), 401)
	check("tampered body", post(now, nonce+"b", body, []byte(`{"event":"evil"}`)), 401)
	check("stale timestamp", post(now-3600, nonce+"c", body, body), 401)
	if failed {
		return 1
	}
	fmt.Println("signed-request checks passed.")
	return 0
}
