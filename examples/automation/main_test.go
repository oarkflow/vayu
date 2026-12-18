package main

import (
	"context"
	"fmt"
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
	if status, _, err := client.Get(base + "/admin/ui"); err != nil || status != 200 {
		t.Fatalf("GET /admin/ui expected 200, got %d (err=%v)", status, err)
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
