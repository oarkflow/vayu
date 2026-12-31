package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
)

func TestSecurityWasmFrontendAndEndpoints(t *testing.T) {
	app, wasmBytes := newSecurityApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	base := "http://" + ln.Addr().String()
	client := vayu.NewClient(vayu.ClientAllowPrivate(true))
	ctx := context.Background()

	// Frontend HTML & JS (must contain SRI integrity & SHA-256 attributes)
	resIdx, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/"})
	if err != nil || resIdx.Status != 200 || !strings.Contains(string(resIdx.Body), `integrity="sha256-`) {
		t.Fatalf("GET / expected SRI integrity attribute, got %d %s (err=%v)", resIdx.Status, string(resIdx.Body), err)
	}
	resJS, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/app.js"})
	if err != nil || resJS.Status != 200 || !strings.Contains(string(resJS.Body), "ECDH") {
		t.Fatalf("GET /app.js unexpected: %d (err=%v)", resJS.Status, err)
	}

	// Browser WASM binary
	resWasm, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/security.wasm"})
	if err != nil || resWasm.Status != 200 || !bytes.Equal(resWasm.Body, wasmBytes) {
		t.Fatalf("GET /security.wasm unexpected: %d len=%d (err=%v)", resWasm.Status, len(resWasm.Body), err)
	}
	if ct := resWasm.Header("Content-Type"); ct != "application/wasm" {
		t.Fatalf("expected application/wasm Content-Type, got %q", ct)
	}

	// Dynamic integrity manifest (/wasm/integrity.json)
	resInt, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/wasm/integrity.json"})
	if err != nil || resInt.Status != 200 || !strings.Contains(string(resInt.Body), `"wasm_sha256"`) || !strings.Contains(string(resInt.Body), `"/app.js"`) {
		t.Fatalf("GET /wasm/integrity.json unexpected: %d %s (err=%v)", resInt.Status, string(resInt.Body), err)
	}

	wSum := sha256.Sum256(wasmBytes)
	wasmHex := hex.EncodeToString(wSum[:])
	jSum := sha256.Sum256(resJS.Body)
	jsHex := hex.EncodeToString(jSum[:])

	// Unattested request to /api/orders -> 401
	if status, _, err := client.Post(base+"/api/orders", []byte(`{"item":"x","amount":1}`)); err != nil || status != 401 {
		t.Fatalf("unattested /api/orders expected 401, got %d (err=%v)", status, err)
	}

	// Tampered wasm_hash in handshake -> 403
	curve := ecdh.P256()
	clientPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badHSBody, _ := json.Marshal(map[string]string{
		"client_pub": hex.EncodeToString(clientPriv.PublicKey().Bytes()),
		"wasm_hash":  "0000000000000000000000000000000000000000000000000000000000000000",
		"js_hash":    jsHex,
	})
	resBadHS, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method:  "POST",
		URL:     base + "/wasm/handshake",
		Body:    badHSBody,
		Headers: map[string]string{"Content-Type": "application/json"},
	})
	if err != nil || resBadHS.Status != 403 {
		t.Fatalf("tampered wasm_hash expected 403, got %d %s (err=%v)", resBadHS.Status, string(resBadHS.Body), err)
	}

	// Valid ECDH P-256 handshake bound to WASM & JS hashes -> 200
	hsBody, _ := json.Marshal(map[string]string{
		"client_pub": hex.EncodeToString(clientPriv.PublicKey().Bytes()),
		"wasm_hash":  wasmHex,
		"js_hash":    jsHex,
	})
	resHS, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method:  "POST",
		URL:     base + "/wasm/handshake",
		Body:    hsBody,
		Headers: map[string]string{"Content-Type": "application/json"},
	})
	if err != nil || resHS.Status != 200 {
		t.Fatalf("handshake expected 200, got %d %s (err=%v)", resHS.Status, string(resHS.Body), err)
	}
	var hs struct {
		SessionID string `json:"session_id"`
		ServerPub string `json:"server_pub"`
	}
	if err := json.Unmarshal(resHS.Body, &hs); err != nil || hs.SessionID == "" || hs.ServerPub == "" {
		t.Fatalf("bad handshake response: %s (err=%v)", string(resHS.Body), err)
	}
	serverPubBytes, err := hex.DecodeString(hs.ServerPub)
	if err != nil {
		t.Fatal(err)
	}
	serverPub, err := curve.NewPublicKey(serverPubBytes)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey, err := vayu.DeriveCooperativeKey(shared, hs.SessionID, wasmHex, jsHex)
	if err != nil {
		t.Fatal(err)
	}
	host := ln.Addr().String()
	send := func(nonceHex string, tamper bool) (int, []byte, string, string, string) {
		tsStr := fmt.Sprintf("%d", time.Now().Unix())
		plain := []byte(`{"item":"keyboard","amount":149.5}`)
		aad := vayu.CooperativeCanonical("POST", host, "/api/orders", "", "application/octet-stream", hs.SessionID, tsStr, nonceHex, nil)
		cipher, err := vayu.CooperativeEncrypt(sessionKey, plain, aad)
		if err != nil {
			t.Fatal(err)
		}
		sig := vayu.CooperativeSign(sessionKey, "POST", host, "/api/orders", "", "application/octet-stream", hs.SessionID, tsStr, nonceHex, cipher)
		if tamper {
			cipher[0] ^= 0x01
		}
		res, err := client.DoResponse(ctx, vayu.ClientRequest{
			Method: "POST", URL: base + "/api/orders", Body: cipher,
			Headers: map[string]string{
				"Content-Type":  "application/octet-stream",
				"X-Vayu-Client": "cooperative-v2", "X-Vayu-Session": hs.SessionID,
				"X-Vayu-Timestamp": tsStr, "X-Vayu-Nonce": nonceHex,
				"X-Vayu-Signature": sig, "X-Vayu-Encrypted": "aesgcm-v2",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.Status, res.Body, res.Header("X-Vayu-Resp-Sig"), tsStr, nonceHex
	}
	nonceHex := "00112233445566778899aabbccddeeff"
	status, respBody, respSig, tsStr, _ := send(nonceHex, false)
	if status != 200 {
		t.Fatalf("secured /api/orders expected 200, got %d %s", status, respBody)
	}
	expectSig := vayu.CooperativeSign(sessionKey, "200", host, "/api/orders", "", "application/octet-stream", hs.SessionID, tsStr, nonceHex, respBody)
	if respSig != expectSig {
		t.Fatalf("response signature mismatch")
	}
	aad := vayu.CooperativeCanonical("200", host, "/api/orders", "", "application/octet-stream", hs.SessionID, tsStr, nonceHex, nil)
	plainResp, err := vayu.CooperativeDecrypt(sessionKey, respBody, aad)
	if err != nil || !strings.Contains(string(plainResp), `"order_id":"ord_1001"`) {
		t.Fatalf("decrypted response unexpected: %s err=%v", plainResp, err)
	}
	// Replay same nonce (fresh valid signature) -> 409
	if status, _, _, _, _ := send(nonceHex, false); status != 409 {
		t.Fatalf("replay expected 409, got %d", status)
	}
	// Tampered ciphertext -> 401, and must NOT burn the nonce:
	// the same nonce then succeeds with a valid request.
	tamperNonce := "ffeeddccbbaa99887766554433221100"
	if status, _, _, _, _ := send(tamperNonce, true); status != 401 {
		t.Fatalf("tamper expected 401, got %d", status)
	}
	if status, _, _, _, _ := send(tamperNonce, false); status != 200 {
		t.Fatalf("nonce burned by forged request: got %d want 200", status)
	}

	// Server WASM policy & BuiltinWAF checks
	if status, _, err := client.Do("DELETE", base+"/orders/1", nil); err != nil || status != 403 {
		t.Fatalf("DELETE /orders/1 expected 403, got %d (err=%v)", status, err)
	}
	if status, _, err := client.Get(base + "/leak"); err != nil || status != 403 {
		t.Fatalf("GET /leak expected 403, got %d (err=%v)", status, err)
	}
	if status, _, err := client.Get(base + "/files/..%2fetc/passwd"); err != nil || status != 403 {
		t.Fatalf("GET /files/..%%2fetc/passwd expected 403, got %d (err=%v)", status, err)
	}
}
