package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
)

func TestAutomationFlowQueueEventsAndUI(t *testing.T) {
	app, state := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	state.setBaseURL(base)
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	client := vayu.NewClient(vayu.ClientAllowPrivate(true))

	// 1. Web UI + CSS/JS + /admin/ui
	if status, body, err := client.Get(base + "/"); err != nil || status != 200 || !strings.Contains(string(body), "Workflow, Queue") {
		t.Fatalf("GET / expected automation UI, got %d (err=%v)", status, err)
	}
	if status, _, err := client.Get(base + "/assets/app.css"); err != nil || status != 200 {
		t.Fatalf("GET /assets/app.css expected 200, got %d (err=%v)", status, err)
	}
	if status, _, err := client.Get(base + "/assets/app.js"); err != nil || status != 200 {
		t.Fatalf("GET /assets/app.js expected 200, got %d (err=%v)", status, err)
	}
	if status, uiBody, err := client.Get(base + "/admin/ui"); err != nil || status != 200 || !strings.Contains(string(uiBody), `id="token"`) || !strings.Contains(string(uiBody), `id="b-save"`) || !strings.Contains(string(uiBody), `editor.js`) {
		t.Fatalf("GET /admin/ui expected SPL editor DOM, got %d %s (err=%v)", status, string(uiBody), err)
	}
	if status, _, err := client.Get(base + "/assets/editor.css"); err != nil || status != 200 {
		t.Fatalf("GET /assets/editor.css expected 200, got %d (err=%v)", status, err)
	}
	if status, _, err := client.Get(base + "/assets/editor.js"); err != nil || status != 200 {
		t.Fatalf("GET /assets/editor.js expected 200, got %d (err=%v)", status, err)
	}

	// 2. Multi-step Flow (VIP branch via github.com/oarkflow/rules) -> publishes job & emits event
	status, body, err := client.Post(base+"/api/orders", []byte(`{"customer":"Alice","amount":150}`))
	if err != nil || status != 200 || !strings.Contains(string(body), `"tier":"vip-priority"`) {
		t.Fatalf("POST /api/orders expected vip-priority, got %d %s (err=%v)", status, string(body), err)
	}
	statusStd, bodyStd, err := client.Post(base+"/api/orders", []byte(`{"customer":"Bob","amount":40}`))
	if err != nil || statusStd != 200 || !strings.Contains(string(bodyStd), `"tier":"standard"`) {
		t.Fatalf("POST /api/orders expected standard, got %d %s (err=%v)", statusStd, string(bodyStd), err)
	}

	// 3. Direct Publish/Consume + Emit/OnEvent
	if status, _, err := client.Post(base+"/api/jobs", []byte(`{"task":"sync"}`)); err != nil || status != 200 {
		t.Fatalf("POST /api/jobs expected 200, got %d (err=%v)", status, err)
	}
	if status, _, err := client.Post(base+"/api/events/report", nil); err != nil || status != 200 {
		t.Fatalf("POST /api/events/report expected 200, got %d (err=%v)", status, err)
	}

	// 4. Verify async Consume, OnEvent & background action client recorded state
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, stateBytes, err := client.Get(base + "/api/state")
		if err == nil {
			var st struct {
				Jobs    []vayu.Map `json:"jobs"`
				Events  []vayu.Map `json:"events"`
				Actions []vayu.Map `json:"actions"`
			}
			if json.Unmarshal(stateBytes, &st) == nil && len(st.Jobs) >= 2 && len(st.Events) >= 2 && len(st.Actions) >= 2 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for Consume/OnEvent/Action state: %s", string(stateBytes))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestGraphWorkflows(t *testing.T) {
	app, _ := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()
	base := "http://" + ln.Addr().String()
	client := vayu.NewClient(vayu.ClientAllowPrivate(true))

	cases := []struct{ name, body, want string }{
		{"iterator-parallel", `{}`, `"total":55`},
		{"iterator-batches", `{}`, `"batchSizes":[3,3,1]`},
		{"iterator-nested", `{}`, `"flat":[1,4,9,16,25,36]`},
		{"while-loop", `{}`, `"n":5`},
		{"repeat", `{}`, `"k":30`},
		{"fan-out-fan-in", `{}`, `"merged"`},
		{"join-all-dead-path", `{"vip":true}`, `"path":"vip"`},
		{"join-all-dead-path", `{"vip":false}`, `"path":"standard"`},
		{"quorum-join", `{}`, `"quorumReached":true`},
		{"switch-router", `{"kind":"refund"}`, `"routed":"refunds"`},
		{"switch-router", `{"kind":"x","urgent":true}`, `"routed":"urgent"`},
		{"switch-router", `{"kind":"x"}`, `"routed":"other"`},
		{"exclusive-gateway", `{"score":95}`, `"tier":"gold"`},
		{"exclusive-gateway", `{"score":60}`, `"tier":"silver"`},
		{"exclusive-gateway", `{"score":5}`, `"tier":"bronze"`},
		{"retry-and-error-port", `{"failures":2}`, `succeeded after retries`},
		{"retry-and-error-port", `{"failures":9}`, `failed via error port`},
		{"continue-on-error", `{}`, `"continued":true`},
		{"stop-early", `{}`, `"before":true`},
		{"dedupe", `{"id":"a1"}`, `"status":"processed"`},
		{"dedupe", `{"id":"a1"}`, `duplicate ignored`},
		{"data-pipeline", `{}`, `"safeUser":{"id":1,"name":"Ada"}`},
		{"sub-workflow-call", `{"n":7}`, `"squared":49`},
	}
	for _, tc := range cases {
		status, body, err := client.Post(base+"/api/wf/"+tc.name, []byte(tc.body))
		if err != nil || status != 200 || !strings.Contains(string(body), tc.want) {
			t.Errorf("%s %s: status=%d err=%v want %s in %s", tc.name, tc.body, status, err, tc.want, body)
		}
	}

	// Approval: signal arrives while the workflow is suspended.
	done := make(chan string, 1)
	go func() {
		_, body, _ := client.Post(base+"/api/wf/approval-wait", []byte(`{"id":"42"}`))
		done <- string(body)
	}()
	time.Sleep(200 * time.Millisecond)
	if status, _, err := client.Post(base+"/api/signal/approval-42", []byte(`{"ok":true}`)); err != nil || status != 200 {
		t.Fatalf("signal: %d %v", status, err)
	}
	select {
	case body := <-done:
		if !strings.Contains(body, `"result":"approved"`) {
			t.Fatalf("approval body: %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("approval workflow did not resume")
	}
}

// Every workflow in the BCL catalog runs from its own sample input and
// produces its declared expectation; executions and the UI are served.
func TestCatalogDrivenWorkflowsAndUI(t *testing.T) {
	app, _ := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()
	base := "http://" + ln.Addr().String()
	client := vayu.NewClient(vayu.ClientAllowPrivate(true))

	status, page, err := client.Get(base + "/")
	if err != nil || status != 200 || !strings.Contains(string(page), "Graph workflows") || !strings.Contains(string(page), `id="wf-graph"`) {
		t.Fatalf("UI missing graph workflows panel: %d %v", status, err)
	}
	status, js, _ := client.Get(base + "/assets/app.js")
	if status != 200 || !strings.Contains(string(js), "/api/workflows") {
		t.Fatalf("app.js missing workflow panel: %d", status)
	}

	status, body, err := client.Get(base + "/api/workflows")
	if err != nil || status != 200 {
		t.Fatalf("catalog: %d %v", status, err)
	}
	var catalog []workflowInfo
	if err := json.Unmarshal(body, &catalog); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, wf := range catalog {
		if wf.Internal {
			continue
		}
		if wf.Title == "" || wf.Description == "" || wf.Expect == "" || len(wf.Nodes) == 0 || wf.Path == "" {
			t.Errorf("%s: incomplete catalog entry %+v", wf.Name, wf)
			continue
		}
		sample := map[string]any{}
		for k, v := range wf.Sample {
			sample[k] = v
		}
		if f, _ := wf.UI["unique_field"].(string); f != "" {
			sample[f] = fmt.Sprint(sample[f], "-", time.Now().UnixNano())
		}
		payload, _ := json.Marshal(sample)
		if prefix, _ := wf.UI["signal_prefix"].(string); prefix != "" {
			field, _ := wf.UI["signal_field"].(string)
			key := prefix + fmt.Sprint(sample[field])
			go func() {
				time.Sleep(200 * time.Millisecond)
				_, _, _ = client.Post(base+"/api/signal/"+key, []byte(`{"approved":true}`))
			}()
		}
		status, out, err := client.Post(base+wf.Path, payload)
		if err != nil || status != 200 || !strings.Contains(string(out), wf.Expect) {
			t.Errorf("%s: status=%d err=%v want %q in %s", wf.Name, status, err, wf.Expect, out)
			continue
		}
		ran++
	}
	if ran < 18 {
		t.Fatalf("expected at least 18 runnable workflows, ran %d", ran)
	}

	status, body, err = client.Get(base + "/api/executions?workflow=iterator-parallel")
	if err != nil || status != 200 {
		t.Fatalf("executions: %d %v", status, err)
	}
	var execs []struct {
		Workflow string `json:"workflow"`
		Status   string `json:"status"`
		Steps    []struct {
			Name string `json:"name"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(body, &execs); err != nil || len(execs) == 0 || execs[0].Status != "succeeded" || len(execs[0].Steps) < 5 {
		t.Fatalf("executions trace unexpected: %s (%v)", body, err)
	}
}

// The data-flow workflow exposes per-step input/output, loop-free lineage and
// skipped branches through the executions API.
func TestDataFlowTraceOverHTTP(t *testing.T) {
	app, _ := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()
	base := "http://" + ln.Addr().String()
	client := vayu.NewClient(vayu.ClientAllowPrivate(true))

	status, body, err := client.Post(base+"/api/wf/data-flow", []byte(`{"amount":120}`))
	if err != nil || status != 200 || !strings.Contains(string(body), "total 150 came from vip") {
		t.Fatalf("data-flow: %d %s (%v)", status, body, err)
	}
	_, body, _ = client.Get(base + "/api/executions?workflow=data-flow")
	var execs []struct {
		Lineage map[string]string `json:"lineage"`
		Steps   []struct {
			Name   string         `json:"name"`
			Status string         `json:"status"`
			Reason string         `json:"reason"`
			Pinned bool           `json:"pinned"`
			From   []string       `json:"from"`
			Output map[string]any `json:"output"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(body, &execs); err != nil || len(execs) == 0 {
		t.Fatalf("executions: %s (%v)", body, err)
	}
	ex := execs[0]
	by := map[string]int{}
	for i, s := range ex.Steps {
		by[s.Name] = i
	}
	if s := ex.Steps[by["lookup"]]; !s.Pinned || s.Output["fx_rate"] != 1.25 {
		t.Errorf("lookup step: %+v", s)
	}
	if s := ex.Steps[by["standard"]]; s.Status != "skipped" || !strings.Contains(s.Reason, "run_if") {
		t.Errorf("standard step should be skipped by run_if: %+v", s)
	}
	if s := ex.Steps[by["report"]]; len(s.From) != 1 || s.From[0] != "vip" {
		t.Errorf("report step upstream: %+v", s)
	}
	if ex.Lineage["fx_rate"] != "lookup" || ex.Lineage["total"] != "price" || ex.Lineage["tier"] != "vip" || ex.Lineage["currency"] != "settings" {
		t.Errorf("lineage: %v", ex.Lineage)
	}
	if ex.Steps[by["cleanup"]].Status != "succeeded" {
		t.Errorf("always_run cleanup did not run: %+v", ex.Steps[by["cleanup"]])
	}
}

func readWSFrame(br *bufio.Reader) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return "", err
	}
	plen := int(hdr[1] & 0x7f)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return "", err
		}
		plen = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return "", err
		}
		plen = int(binary.BigEndian.Uint64(ext[:]))
	}
	payload := make([]byte, plen)
	if _, err := io.ReadFull(br, payload); err != nil {
		return "", err
	}
	return string(payload), nil
}

func writeWSMaskedText(conn net.Conn, text []byte) error {
	mask := [4]byte{1, 2, 3, 4}
	var hdr []byte
	if len(text) < 126 {
		hdr = []byte{0x81, 0x80 | byte(len(text))}
	} else {
		hdr = make([]byte, 4)
		hdr[0] = 0x81
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(text)))
	}
	frame := make([]byte, len(hdr)+4+len(text))
	copy(frame, hdr)
	copy(frame[len(hdr):len(hdr)+4], mask[:])
	for i, b := range text {
		frame[len(hdr)+4+i] = b ^ mask[i%4]
	}
	_, err := conn.Write(frame)
	return err
}

func TestSeamlessWSBrokerSSEAndWorkflow(t *testing.T) {
	app, state := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	base := "http://" + addr
	state.setBaseURL(base)
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	// 1. Connect SSE (/events/stream)
	sseConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sseConn.Close()
	_ = sseConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = sseConn.Write([]byte("GET /events/stream HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n"))
	sseReader := bufio.NewReader(sseConn)
	for {
		line, err := sseReader.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE handshake failed: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// 2. Connect WebSocket (/ws/events)
	wsConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_ = wsConn.SetDeadline(time.Now().Add(5 * time.Second))
	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	_, _ = wsConn.Write([]byte("GET /ws/events HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"))
	wsReader := bufio.NewReader(wsConn)
	var wsHdr strings.Builder
	for {
		line, err := wsReader.ReadString('\n')
		if err != nil {
			t.Fatalf("WS handshake failed: %v", err)
		}
		wsHdr.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if !strings.Contains(wsHdr.String(), base64.StdEncoding.EncodeToString(h[:])) {
		t.Fatalf("bad WS handshake:\n%s", wsHdr.String())
	}

	// Give SSE & WS goroutines a moment to register subscriptions
	time.Sleep(40 * time.Millisecond)

	// 3. Send event over WebSocket -> OnEvent -> oarkflow/broker -> HTTP action -> action.completed
	if err := writeWSMaskedText(wsConn, []byte(`{"event":"action.requested","data":{"source":"ws-test"}}`)); err != nil {
		t.Fatal(err)
	}

	// 4. Run BCL workflow that publishes to broker & emits event -> workflow.completed + job.processed
	client := vayu.NewClient(vayu.ClientAllowPrivate(true))
	status, out, err := client.Post(base+"/api/wf/broker-event-pipeline", []byte(`{"task":"dispatch-order-99","priority":"high"}`))
	if err != nil || status != 200 || !strings.Contains(string(out), `"queued":true`) {
		t.Fatalf("broker-event-pipeline failed: %d %s (err=%v)", status, string(out), err)
	}

	wantEvents := []string{"action.requested", "action.completed", "job.processed", "workflow.completed"}

	wsGot := map[string]bool{}
	wsDone := make(chan error, 1)
	go func() {
		for len(wsGot) < len(wantEvents) {
			msg, err := readWSFrame(wsReader)
			if err != nil {
				wsDone <- err
				return
			}
			for _, ev := range wantEvents {
				if strings.Contains(msg, `"`+ev+`"`) {
					wsGot[ev] = true
				}
			}
		}
		wsDone <- nil
	}()

	sseGot := map[string]bool{}
	sseDone := make(chan error, 1)
	go func() {
		for len(sseGot) < len(wantEvents) {
			line, err := sseReader.ReadString('\n')
			if err != nil {
				sseDone <- err
				return
			}
			for _, ev := range wantEvents {
				if strings.Contains(line, "event: "+ev) {
					sseGot[ev] = true
				}
			}
		}
		sseDone <- nil
	}()

	if err := <-wsDone; err != nil {
		t.Fatalf("WebSocket did not receive all events %v (got=%v): %v", wantEvents, wsGot, err)
	}
	if err := <-sseDone; err != nil {
		t.Fatalf("SSE did not receive all events %v (got=%v): %v", wantEvents, sseGot, err)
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

func TestAutomationWasmSecuredRequestResponse(t *testing.T) {
	app, state := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	state.setBaseURL(base)
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	client := vayu.NewClient(vayu.ClientAllowPrivate(true))
	ctx := context.Background()

	// 1. Unauthenticated secured request -> 401
	if status, _, err := client.Post(base+"/api/secured/orders", []byte(`{"customer":"Eve","amount":100}`)); err != nil || status != 401 {
		t.Fatalf("unauthenticated /api/secured/orders expected 401, got %d (err=%v)", status, err)
	}

	// 2. Fetch WASM, app.js, and integrity manifest
	resWasm, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/assets/security.wasm"})
	if err != nil || resWasm.Status != 200 || resWasm.Header("Content-Type") != "application/wasm" {
		t.Fatalf("GET /assets/security.wasm unexpected: status=%d ct=%q err=%v", resWasm.Status, resWasm.Header("Content-Type"), err)
	}
	resJS, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/assets/app.js"})
	if err != nil || resJS.Status != 200 {
		t.Fatalf("GET /assets/app.js unexpected: %d %v", resJS.Status, err)
	}
	resInt, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/wasm/integrity.json"})
	if err != nil || resInt.Status != 200 || !strings.Contains(string(resInt.Body), `"wasm_sha256"`) {
		t.Fatalf("GET /wasm/integrity.json unexpected: %d %s %v", resInt.Status, string(resInt.Body), err)
	}

	wSum := sha256.Sum256(resWasm.Body)
	wasmHex := hex.EncodeToString(wSum[:])
	jSum := sha256.Sum256(resJS.Body)
	jsHex := hex.EncodeToString(jSum[:])

	// 3. ECDH P-256 handshake bound to WASM & JS hashes
	curve := ecdh.P256()
	clientPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatalf("bad handshake: %s %v", string(resHS.Body), err)
	}
	serverPubBytes, _ := hex.DecodeString(hs.ServerPub)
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

	sendSecured := func(path string, plain []byte, nonce32 uint32, tamper bool) (int, string) {
		nonceHex := fmt.Sprintf("%08x", nonce32)
		ts32 := uint32(time.Now().Unix())
		tsStr := fmt.Sprintf("%d", ts32)
		cipher := goRefCrypt(keys, plain, nonce32, ts32)
		msg := append([]byte("POST\n"+path+"\n"+tsStr+"\n"+nonceHex+"\n"), cipher...)
		sig := goRefMacHex(keys, msg, nonce32, ts32)
		if tamper && len(cipher) > 0 {
			cipher[0] ^= 0x01
		}
		res, err := client.DoResponse(ctx, vayu.ClientRequest{
			Method: "POST",
			URL:    base + path,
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
		if err != nil {
			t.Fatal(err)
		}
		if res.Status == 200 {
			respNonce := nonce32 ^ 0xA5A5A5A5
			respMsg := append([]byte("200\n"+tsStr+"\n"+nonceHex+"\n"), res.Body...)
			if res.Header("X-Vayu-Resp-Sig") != goRefMacHex(keys, respMsg, respNonce, ts32) {
				t.Fatalf("response signature mismatch on %s", path)
			}
			return res.Status, string(goRefCrypt(keys, res.Body, respNonce, ts32))
		}
		return res.Status, string(res.Body)
	}

	// 4. Secured order flow + encrypted response
	stOrder, plainOrder := sendSecured("/api/secured/orders", []byte(`{"customer":"Alice","amount":150}`), 0x11223344, false)
	if stOrder != 200 || !strings.Contains(plainOrder, `"tier":"vip-priority"`) {
		t.Fatalf("secured order expected 200 vip-priority, got %d %s", stOrder, plainOrder)
	}

	// 5. Secured BCL workflow + encrypted response
	stWF, plainWF := sendSecured("/api/secured/wf/broker-event-pipeline", []byte(`{"task":"secured-job","priority":"high"}`), 0x55667788, false)
	if stWF != 200 || !strings.Contains(plainWF, "broker+ws+sse") {
		t.Fatalf("secured workflow expected 200 broker+ws+sse, got %d %s", stWF, plainWF)
	}

	// 6. Replay same nonce -> 409
	stReplay, _ := sendSecured("/api/secured/orders", []byte(`{"customer":"Alice","amount":150}`), 0x11223344, false)
	if stReplay != 409 {
		t.Fatalf("replayed nonce expected 409, got %d", stReplay)
	}

	// 7. Tampered ciphertext -> 401
	stTamper, _ := sendSecured("/api/secured/orders", []byte(`{"customer":"Mallory","amount":500}`), 0x99aabbcc, true)
	if stTamper != 401 {
		t.Fatalf("tampered ciphertext expected 401, got %d", stTamper)
	}
}

func TestAutomationTCPGuardBusinessRules(t *testing.T) {
	app, state := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	state.setBaseURL(base)
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	client := vayu.NewClient(vayu.ClientAllowPrivate(true))
	ctx := context.Background()

	// 1. Normal order within business limit -> 200 + X-TCPGuard-Decision: allow
	resOK, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method:  "POST",
		URL:     base + "/api/orders",
		Body:    []byte(`{"customer":"Alice","amount":150}`),
		Headers: map[string]string{"Content-Type": "application/json"},
	})
	if err != nil || resOK.Status != 200 || resOK.Header("X-TCPGuard-Decision") != "allow" {
		t.Fatalf("expected 200 allow, got %d dec=%q body=%s (err=%v)", resOK.Status, resOK.Header("X-TCPGuard-Decision"), string(resOK.Body), err)
	}

	// 2. Oversized order (> 10000) -> blocked by github.com/oarkflow/tcpguard business rule
	resAmt, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method:  "POST",
		URL:     base + "/api/orders",
		Body:    []byte(`{"customer":"Bob","amount":25000}`),
		Headers: map[string]string{"Content-Type": "application/json"},
	})
	if err != nil || resAmt.Status != 403 || resAmt.Header("X-TCPGuard-Decision") != "block" {
		t.Fatalf("expected 403 block for oversized order, got %d dec=%q body=%s (err=%v)", resAmt.Status, resAmt.Header("X-TCPGuard-Decision"), string(resAmt.Body), err)
	}

	// 3. Sanctioned country header -> blocked by tcpguard rule
	resCC, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/api/orders",
		Body:   []byte(`{"customer":"Charlie","amount":50}`),
		Headers: map[string]string{
			"Content-Type": "application/json",
			"X-Country":    "KP",
		},
	})
	if err != nil || resCC.Status != 403 || resCC.Header("X-TCPGuard-Decision") != "block" {
		t.Fatalf("expected 403 block for sanctioned country, got %d dec=%q body=%s (err=%v)", resCC.Status, resCC.Header("X-TCPGuard-Decision"), string(resCC.Body), err)
	}
}
