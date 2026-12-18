package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
)

func TestAutomationFlowQueueEventsAndUI(t *testing.T) {
	app, _ := newAutomationApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	base := "http://" + ln.Addr().String()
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
	if status, _, err := client.Get(base + "/admin/ui"); err != nil || status != 200 {
		t.Fatalf("GET /admin/ui expected 200, got %d (err=%v)", status, err)
	}

	// 2. Multi-step Flow (VIP branch) -> publishes job & emits event
	status, body, err := client.Post(base+"/api/orders", []byte(`{"customer":"Alice","amount":150}`))
	if err != nil || status != 200 || !strings.Contains(string(body), `"tier":"vip-priority"`) {
		t.Fatalf("POST /api/orders expected vip-priority, got %d %s (err=%v)", status, string(body), err)
	}

	// 3. Direct Publish/Consume + Emit/OnEvent
	if status, _, err := client.Post(base+"/api/jobs", []byte(`{"task":"sync"}`)); err != nil || status != 200 {
		t.Fatalf("POST /api/jobs expected 200, got %d (err=%v)", status, err)
	}
	if status, _, err := client.Post(base+"/api/events/report", nil); err != nil || status != 200 {
		t.Fatalf("POST /api/events/report expected 200, got %d (err=%v)", status, err)
	}

	// 4. Verify async Consume & OnEvent recorded state
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, stateBytes, err := client.Get(base + "/api/state")
		if err == nil {
			var st struct {
				Jobs   []vayu.Map `json:"jobs"`
				Events []vayu.Map `json:"events"`
			}
			if json.Unmarshal(stateBytes, &st) == nil && len(st.Jobs) >= 2 && len(st.Events) >= 2 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for Consume/OnEvent state: %s", string(stateBytes))
		}
		time.Sleep(25 * time.Millisecond)
	}
}
