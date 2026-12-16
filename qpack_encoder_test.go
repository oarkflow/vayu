//go:build !vayu_lite

package vayu

import (
	"strings"
	"testing"
)

func TestQPACKEncoderDynamicRoundtrip(t *testing.T) {
	enc := newQPACKEncoder(4096)
	dec := &qpackDecoder{capacity: 4096}
	headers := [][2]string{
		{":status", "200"},
		{"content-type", "application/json"},
		{"x-request-id", "abc-123"},
		{"x-custom", "value1"},
	}
	instr, block := enc.encode(headers)
	if err := dec.HandleEncoderStream(instr); err != nil {
		t.Fatal(err)
	}
	got, err := dec.decodeBlock(block)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(headers) {
		t.Fatalf("roundtrip count: %v", got)
	}
	for i := range headers {
		if got[i] != headers[i] {
			t.Fatalf("roundtrip %d: got %v want %v", i, got[i], headers[i])
		}
	}
	// Second response reuses dynamic entries (no new inserts for same).
	instr2, block2 := enc.encode(headers)
	if err := dec.HandleEncoderStream(instr2); err != nil {
		t.Fatal(err)
	}
	got2, err := dec.decodeBlock(block2)
	if err != nil || len(got2) != len(headers) || got2[2] != headers[2] {
		t.Fatalf("second roundtrip: %v %v", got2, err)
	}
}

func TestBuiltinNodes(t *testing.T) {
	app := New()
	def := &WorkflowDef{
		Name: "nodes-test",
		Nodes: []NodeDef{
			{Name: "t", Type: "data.transform", Config: map[string]any{
				"greeting": "{{ $json.name }}", "kind": "order",
			}},
			{Name: "h", Type: "crypto.hash", Config: map[string]any{
				"from": "greeting", "to": "digest",
			}},
			{Name: "tmpl", Type: "text.template", Config: map[string]any{
				"template": "Hello {{ $vars.greeting }}!", "to": "msg",
			}},
			{Name: "sw", Type: "logic.switch", Config: map[string]any{
				"on": "{{ $vars.kind }}",
			}},
			{Name: "ord", Type: "data.set", Config: map[string]any{"routed": "order-path"}},
			{Name: "other", Type: "data.set", Config: map[string]any{"routed": "other-path"}},
		},
		Edges: []EdgeDef{
			{From: "t", To: "h"}, {From: "h", To: "tmpl"}, {From: "tmpl", To: "sw"},
			{From: "sw", Port: "order", To: "ord"},
			{From: "sw", Port: "refund", To: "other"},
		},
	}
	c := newCtx(app)
	c.body = []byte(`{"name":"Sujit"}`)
	if err := app.executeWorkflowDef(c, def); err != nil {
		t.Fatal(err)
	}
	if c.Var("greeting") != "Sujit" {
		t.Fatalf("transform: %v", c.Var("greeting"))
	}
	if d, _ := c.Var("digest").(string); len(d) != 64 {
		t.Fatalf("hash: %v", c.Var("digest"))
	}
	if c.Var("msg") != "Hello Sujit!" {
		t.Fatalf("template: %v", c.Var("msg"))
	}
	if c.Var("routed") != "order-path" {
		t.Fatalf("switch routing: %v", c.Var("routed"))
	}
	if !strings.Contains("order-path", "order") {
		t.Fatal("unreachable")
	}
}
