package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu/json"
)

func TestSecurityWasmFrontendAndEndpoints(t *testing.T) {
	app, wasmBytes := newSecurityApp()

	// Frontend HTML & JS (must contain SRI integrity & SHA-256 attributes)
	reqIdx, _ := http.NewRequest("GET", "/", nil)
	respIdx := app.Test(reqIdx)
	if respIdx.Status != 200 || !strings.Contains(respIdx.String(), `integrity="sha256-`) {
		t.Fatalf("GET / expected SRI integrity attribute, got %d %s", respIdx.Status, respIdx.String())
	}
	reqJS, _ := http.NewRequest("GET", "/app.js", nil)
	respJS := app.Test(reqJS)
	if respJS.Status != 200 || !strings.Contains(respJS.String(), "ECDH") {
		t.Fatalf("GET /app.js unexpected: %d", respJS.Status)
	}

	// Browser WASM binary
	reqWasm, _ := http.NewRequest("GET", "/security.wasm", nil)
	respWasm := app.Test(reqWasm)
	if respWasm.Status != 200 || !bytes.Equal(respWasm.Body, wasmBytes) {
		t.Fatalf("GET /security.wasm unexpected: %d len=%d", respWasm.Status, len(respWasm.Body))
	}
	if ct := respWasm.Headers["Content-Type"]; len(ct) == 0 || ct[0] != "application/wasm" {
		t.Fatalf("expected application/wasm Content-Type, got %v", respWasm.Headers)
	}

	// Dynamic integrity manifest (/wasm/integrity.json)
	reqInt, _ := http.NewRequest("GET", "/wasm/integrity.json", nil)
	respInt := app.Test(reqInt)
	if respInt.Status != 200 || !strings.Contains(respInt.String(), `"wasm_sha256"`) || !strings.Contains(respInt.String(), `"/app.js"`) {
		t.Fatalf("GET /wasm/integrity.json unexpected: %d %s", respInt.Status, respInt.String())
	}

	wSum := sha256.Sum256(wasmBytes)
	wasmHex := hex.EncodeToString(wSum[:])
	jSum := sha256.Sum256(respJS.Body)
	jsHex := hex.EncodeToString(jSum[:])

	// Unattested request to /api/orders -> 401
	reqUnauth, _ := http.NewRequest("POST", "/api/orders", strings.NewReader(`{"item":"x","amount":1}`))
	if r := app.Test(reqUnauth); r.Status != 401 {
		t.Fatalf("unattested /api/orders expected 401, got %d", r.Status)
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
	reqBadHS, _ := http.NewRequest("POST", "/wasm/handshake", bytes.NewReader(badHSBody))
	reqBadHS.Header.Set("Content-Type", "application/json")
	if r := app.Test(reqBadHS); r.Status != 403 {
		t.Fatalf("tampered wasm_hash expected 403, got %d %s", r.Status, r.String())
	}

	// Valid ECDH P-256 handshake bound to WASM & JS hashes -> 200
	hsBody, _ := json.Marshal(map[string]string{
		"client_pub": hex.EncodeToString(clientPriv.PublicKey().Bytes()),
		"wasm_hash":  wasmHex,
		"js_hash":    jsHex,
	})
	reqHS, _ := http.NewRequest("POST", "/wasm/handshake", bytes.NewReader(hsBody))
	reqHS.Header.Set("Content-Type", "application/json")
	respHS := app.Test(reqHS)
	if respHS.Status != 200 {
		t.Fatalf("handshake expected 200, got %d %s", respHS.Status, respHS.String())
	}
	var hs struct {
		SessionID string `json:"session_id"`
		ServerPub string `json:"server_pub"`
	}
	if err := json.Unmarshal(respHS.Body, &hs); err != nil || hs.SessionID == "" || hs.ServerPub == "" {
		t.Fatalf("bad handshake response: %s (err=%v)", respHS.String(), err)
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

	reqSec, _ := http.NewRequest("POST", "/api/orders", bytes.NewReader(cipher))
	reqSec.Header.Set("X-Vayu-Client", "wasm-v1")
	reqSec.Header.Set("X-Vayu-Session", hs.SessionID)
	reqSec.Header.Set("X-Vayu-Timestamp", tsStr)
	reqSec.Header.Set("X-Vayu-Nonce", nonceHex)
	reqSec.Header.Set("X-Vayu-Signature", sig)
	reqSec.Header.Set("X-Vayu-Encrypted", "1")
	respSec := app.Test(reqSec)
	if respSec.Status != 200 {
		t.Fatalf("secured /api/orders expected 200, got %d %s", respSec.Status, respSec.String())
	}
	respNonce := nonce32 ^ 0xA5A5A5A5
	respMsg := append([]byte("200\n"+tsStr+"\n"+nonceHex+"\n"), respSec.Body...)
	if respSec.Headers["X-Vayu-Resp-Sig"][0] != goRefMacHex(keys, respMsg, respNonce, ts32) {
		t.Fatalf("response signature mismatch")
	}
	plainResp := string(goRefCrypt(keys, respSec.Body, respNonce, ts32))
	if !strings.Contains(plainResp, `"order_id":"ord_1001"`) {
		t.Fatalf("decrypted response unexpected: %s", plainResp)
	}

	// Replay same nonce -> 409
	reqReplay, _ := http.NewRequest("POST", "/api/orders", bytes.NewReader(cipher))
	reqReplay.Header.Set("X-Vayu-Client", "wasm-v1")
	reqReplay.Header.Set("X-Vayu-Session", hs.SessionID)
	reqReplay.Header.Set("X-Vayu-Timestamp", tsStr)
	reqReplay.Header.Set("X-Vayu-Nonce", nonceHex)
	reqReplay.Header.Set("X-Vayu-Signature", sig)
	reqReplay.Header.Set("X-Vayu-Encrypted", "1")
	if r := app.Test(reqReplay); r.Status != 409 {
		t.Fatalf("replay expected 409, got %d %s", r.Status, r.String())
	}

	// MITM tamper -> 401
	nonce2 := uint32(0xdeadbeef)
	nonce2Hex := fmt.Sprintf("%08x", nonce2)
	cipher2 := goRefCrypt(keys, plain, nonce2, ts32)
	msg2 := append([]byte("POST\n/api/orders\n"+tsStr+"\n"+nonce2Hex+"\n"), cipher2...)
	sig2 := goRefMacHex(keys, msg2, nonce2, ts32)
	cipher2[0] ^= 0x01
	reqMitm, _ := http.NewRequest("POST", "/api/orders", bytes.NewReader(cipher2))
	reqMitm.Header.Set("X-Vayu-Client", "wasm-v1")
	reqMitm.Header.Set("X-Vayu-Session", hs.SessionID)
	reqMitm.Header.Set("X-Vayu-Timestamp", tsStr)
	reqMitm.Header.Set("X-Vayu-Nonce", nonce2Hex)
	reqMitm.Header.Set("X-Vayu-Signature", sig2)
	reqMitm.Header.Set("X-Vayu-Encrypted", "1")
	if r := app.Test(reqMitm); r.Status != 401 {
		t.Fatalf("MITM tamper expected 401, got %d %s", r.Status, r.String())
	}

	// Server WASM policy & BuiltinWAF checks
	reqDel, _ := http.NewRequest("DELETE", "/orders/1", nil)
	if r := app.Test(reqDel); r.Status != 403 {
		t.Fatalf("DELETE /orders/1 expected 403, got %d", r.Status)
	}
	reqLeak, _ := http.NewRequest("GET", "/leak", nil)
	if r := app.Test(reqLeak); r.Status != 403 {
		t.Fatalf("GET /leak expected 403, got %d", r.Status)
	}
	reqWAF, _ := http.NewRequest("GET", "/files/../etc/passwd", nil)
	if r := app.Test(reqWAF); r.Status != 403 {
		t.Fatalf("GET /files/../etc/passwd expected 403, got %d", r.Status)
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
