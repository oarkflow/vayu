package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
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
	kh := sha256.New()
	_, _ = kh.Write(shared)
	_, _ = kh.Write([]byte(hs.SessionID))
	_, _ = kh.Write([]byte(wasmHex))
	_, _ = kh.Write([]byte(jsHex))
	digest := kh.Sum(nil)
	keys := [4]uint32{
		binary.LittleEndian.Uint32(digest[0:4]),
		binary.LittleEndian.Uint32(digest[4:8]),
		binary.LittleEndian.Uint32(digest[8:12]),
		binary.LittleEndian.Uint32(digest[12:16]),
	}

	// Valid WASM-encrypted + signed request using ephemeral ECDH keys -> 200
	nonce32 := uint32(0x1234abcd)
	nonceHex := fmt.Sprintf("%08x", nonce32)
	ts32 := uint32(time.Now().Unix())
	tsStr := fmt.Sprintf("%d", ts32)
	plain := []byte(`{"item":"keyboard","amount":149.5}`)
	cipher := goRefCrypt(keys, plain, nonce32, ts32)
	msg := append([]byte("POST\n/api/orders\n"+tsStr+"\n"+nonceHex+"\n"), cipher...)
	sig := goRefMacHex(keys, msg, nonce32, ts32)

	resSec, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/api/orders",
		Body:   cipher,
		Headers: map[string]string{
			"X-Vayu-Client":    "wasm-v1",
			"X-Vayu-Session":   hs.SessionID,
			"X-Vayu-Timestamp": tsStr,
			"X-Vayu-Nonce":     nonceHex,
			"X-Vayu-Signature": sig,
			"X-Vayu-Encrypted": "1",
		},
	})
	if err != nil || resSec.Status != 200 {
		t.Fatalf("secured /api/orders expected 200, got %d %s (err=%v)", resSec.Status, string(resSec.Body), err)
	}
	respNonce := nonce32 ^ 0xA5A5A5A5
	respMsg := append([]byte("200\n"+tsStr+"\n"+nonceHex+"\n"), resSec.Body...)
	if resSec.Header("X-Vayu-Resp-Sig") != goRefMacHex(keys, respMsg, respNonce, ts32) {
		t.Fatalf("response signature mismatch")
	}
	plainResp := string(goRefCrypt(keys, resSec.Body, respNonce, ts32))
	if !strings.Contains(plainResp, `"order_id":"ord_1001"`) {
		t.Fatalf("decrypted response unexpected: %s", plainResp)
	}

	// Replay same nonce -> 409
	resReplay, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/api/orders",
		Body:   cipher,
		Headers: map[string]string{
			"X-Vayu-Client":    "wasm-v1",
			"X-Vayu-Session":   hs.SessionID,
			"X-Vayu-Timestamp": tsStr,
			"X-Vayu-Nonce":     nonceHex,
			"X-Vayu-Signature": sig,
			"X-Vayu-Encrypted": "1",
		},
	})
	if err != nil || resReplay.Status != 409 {
		t.Fatalf("replay expected 409, got %d %s (err=%v)", resReplay.Status, string(resReplay.Body), err)
	}

	// MITM tamper -> 401
	nonce2 := uint32(0xdeadbeef)
	nonce2Hex := fmt.Sprintf("%08x", nonce2)
	cipher2 := goRefCrypt(keys, plain, nonce2, ts32)
	msg2 := append([]byte("POST\n/api/orders\n"+tsStr+"\n"+nonce2Hex+"\n"), cipher2...)
	sig2 := goRefMacHex(keys, msg2, nonce2, ts32)
	cipher2[0] ^= 0x01
	resMitm, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/api/orders",
		Body:   cipher2,
		Headers: map[string]string{
			"X-Vayu-Client":    "wasm-v1",
			"X-Vayu-Session":   hs.SessionID,
			"X-Vayu-Timestamp": tsStr,
			"X-Vayu-Nonce":     nonce2Hex,
			"X-Vayu-Signature": sig2,
			"X-Vayu-Encrypted": "1",
		},
	})
	if err != nil || resMitm.Status != 401 {
		t.Fatalf("MITM tamper expected 401, got %d %s (err=%v)", resMitm.Status, string(resMitm.Body), err)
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

func goRefCrypt(keys [4]uint32, in []byte, nonce, ts uint32) []byte {
	sec0 := keys[0]
	out := make([]byte, len(in))
	for i := 0; i < len(in); i++ {
		s := (nonce ^ sec0) + ts*0x9e3779b1 + uint32(i)*0x85ebca6b
		s = (s ^ (s >> 13)) * 0xc2b2ae35
		s = s ^ (s >> 16)
		out[i] = in[i] ^ byte(s&0xff)
	}
	return out
}

func goRefMacHalf(in []byte, kA, kB, p1, p2, nonce, ts uint32) uint32 {
	h := kA ^ kB ^ nonce ^ ts
	for _, b := range in {
		h = (h ^ uint32(b)) * p1
	}
	h = (h ^ (h >> 15)) * p2
	return h ^ (h >> 13)
}

func goRefMacHex(keys [4]uint32, in []byte, nonce, ts uint32) string {
	lo := goRefMacHalf(in, keys[0], keys[1], 0x01000193, 0x85ebca6b, nonce, ts)
	hi := goRefMacHalf(in, keys[2], keys[3], 0x85ebca6b, 0xc2b2ae35, nonce, ts)
	var tag [8]byte
	binary.BigEndian.PutUint32(tag[0:4], hi)
	binary.BigEndian.PutUint32(tag[4:8], lo)
	return hex.EncodeToString(tag[:])
}
