package vayu

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type typedReq struct {
	Name string `json:"name"`
}

func (r typedReq) Validate() error {
	if r.Name == "" {
		return errors.New("name is required")
	}
	return nil
}

type typedRes struct {
	Greeting string `json:"greeting"`
}

func TestTypedGenericHandlersAndTraceLogger(t *testing.T) {
	var logBuf bytes.Buffer
	app := New().UseLogger(NewKVLoggerAdapter(&testKVLogger{buf: logBuf}))
	// Use StructuredLogger with RingSink to verify trace_id & span_id in flat fields
	ring := NewRingSink(16)
	sl := NewStructuredLogger(LogInfo, ring)
	app.UseLogger(sl)
	app.Use(app.RequestLogger())

	HandlePost(app, "/greet", func(c Ctx, req typedReq) (typedRes, error) {
		return typedRes{Greeting: "hi " + req.Name}, nil
	})

	// Valid request with W3C traceparent
	req, _ := http.NewRequest("POST", "/greet", strings.NewReader(`{"name":"Sujit"}`))
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	resp := app.Test(req)
	if resp.Status != 200 || !strings.Contains(resp.String(), `"greeting":"hi Sujit"`) {
		t.Fatalf("HandlePost unexpected: %d %s", resp.Status, resp.String())
	}
	entries := ring.Entries()
	if len(entries) == 0 || entries[0].Fields["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("expected trace_id in RequestLogger fields, got %+v", entries)
	}

	// Validation failure -> 422
	badReq, _ := http.NewRequest("POST", "/greet", strings.NewReader(`{"name":""}`))
	if badResp := app.Test(badReq); badResp.Status != 422 {
		t.Fatalf("expected 422 validation error, got %d %s", badResp.Status, badResp.String())
	}
}

func TestResourceGuardLimits(t *testing.T) {
	app := New(Config{MaxInFlight: 1})
	app.Get("/ok", func(c Ctx) error { return c.SendString("ok") })
	app.inFlightReqs.Store(1)
	req, _ := http.NewRequest("GET", "/ok", nil)
	if resp := app.Test(req); resp.Status != 503 {
		t.Fatalf("expected 503 from MaxInFlight, got %d", resp.Status)
	}
	app.inFlightReqs.Store(0)
	if resp := app.Test(req); resp.Status != 200 {
		t.Fatalf("expected 200 after drain, got %d", resp.Status)
	}
}

func TestWasmSecurityRequestAndResponse(t *testing.T) {
	// Build a minimal .wasm module with:
	// - inspect_request(ptr, len) -> i32: blocks if first byte of memory[ptr] is 'X' (returns 403), else 0
	// - inspect_response(status, ptr, len) -> i32: blocks if memory[ptr] == 'S' (returns 403), else 0
	var wasm bytes.Buffer
	wasm.Write([]byte("\x00asm\x01\x00\x00\x00"))

	// Type section: type 0 = (i32, i32) -> i32; type 1 = (i32, i32, i32) -> i32
	var typeSec bytes.Buffer
	typeSec.WriteByte(2)
	typeSec.Write([]byte{0x60, 2, 0x7f, 0x7f, 1, 0x7f})
	typeSec.Write([]byte{0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	wasm.Write(encodeWasmSection(1, typeSec.Bytes()))

	// Function section: func 0 -> type 0, func 1 -> type 1
	wasm.Write(encodeWasmSection(3, []byte{2, 0, 1}))

	// Export section: "inspect_request" -> func 0, "inspect_response" -> func 1
	var expSec bytes.Buffer
	expSec.WriteByte(2)
	expSec.WriteByte(byte(len("inspect_request")))
	expSec.WriteString("inspect_request")
	expSec.Write([]byte{0x00, 0x00})
	expSec.WriteByte(byte(len("inspect_response")))
	expSec.WriteString("inspect_response")
	expSec.Write([]byte{0x00, 0x01})
	wasm.Write(encodeWasmSection(7, expSec.Bytes()))

	// Code section:
	// func 0: local.get 0, i32.load8_u 0 0, i32.const 'D' (68 = DELETE), i32.eq, if (i32) i32.const 403 else i32.const 0 end, end
	f0 := []byte{
		0x00,                   // 0 locals
		0x20, 0x00,             // local.get 0
		0x2d, 0x00, 0x00,       // i32.load8_u align=0 offset=0
		0x41, 0x44,             // i32.const 'D' (68)
		0x46,                   // i32.eq
		0x04, 0x7f,             // if (result i32)
		0x41, 0x93, 0x03,       // i32.const 403 (SLEB: 0x93 0x03)
		0x05,                   // else
		0x41, 0x00,             // i32.const 0
		0x0b,                   // end if
		0x0b,                   // end func
	}
	// func 1: local.get 1 (ptr), i32.load8_u 0 0, i32.const 'S' (83), i32.eq, if (i32) i32.const 403 else i32.const 0 end, end
	f1 := []byte{
		0x00,
		0x20, 0x01,
		0x2d, 0x00, 0x00,
		0x41, 0x53, // 'S' (83 = 0x53 -> SLEB 0x53? wait 83 > 63 so SLEB is 0xd3 0x00!)
		0x46,
		0x04, 0x7f,
		0x41, 0x93, 0x03,
		0x05,
		0x41, 0x00,
		0x0b,
		0x0b,
	}
	// Fix SLEB for 68 (0xc4 0x00) and 83 (0xd3 0x00)
	f0 = []byte{0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x41, 0xc4, 0x00, 0x46, 0x04, 0x7f, 0x41, 0x93, 0x03, 0x05, 0x41, 0x00, 0x0b, 0x0b}
	f1 = []byte{0x00, 0x20, 0x01, 0x2d, 0x00, 0x00, 0x41, 0xd3, 0x00, 0x46, 0x04, 0x7f, 0x41, 0x93, 0x03, 0x05, 0x41, 0x00, 0x0b, 0x0b}

	var codeSec bytes.Buffer
	codeSec.WriteByte(2)
	codeSec.Write(encodeWasmULEB(uint32(len(f0))))
	codeSec.Write(f0)
	codeSec.Write(encodeWasmULEB(uint32(len(f1))))
	codeSec.Write(f1)
	wasm.Write(encodeWasmSection(10, codeSec.Bytes()))

	mod, err := LoadWasm(wasm.Bytes())
	if err != nil {
		t.Fatalf("LoadWasm: %v", err)
	}

	app := New()
	app.Use(WasmSecurity(WasmSecurityConfig{
		Module:             mod,
		BuiltinWAF:         true,
		SetSecurityHeaders: true,
	}))
	app.Get("/ok", func(c Ctx) error { return c.SendString("hello") })
	app.Get("/files/*path", func(c Ctx) error { return c.SendString("file") })
	app.Get("/secret", func(c Ctx) error { return c.SendString("SECRET-LEAK") })
	app.Delete("/item", func(c Ctx) error { return c.SendString("deleted") })

	// Normal GET passes + gets security headers
	reqOK, _ := http.NewRequest("GET", "/ok", nil)
	respOK := app.Test(reqOK)
	if respOK.Status != 200 || respOK.String() != "hello" {
		t.Fatalf("GET /ok expected 200 hello, got %d %q", respOK.Status, respOK.String())
	}
	if len(respOK.Headers["X-Content-Type-Options"]) == 0 || respOK.Headers["X-Frame-Options"][0] != "DENY" {
		t.Fatalf("expected security headers, got %v", respOK.Headers)
	}

	// BuiltinWAF blocks path traversal
	reqWAF, _ := http.NewRequest("GET", "/files/../etc/passwd", nil)
	if respWAF := app.Test(reqWAF); respWAF.Status != 403 {
		t.Fatalf("WAF expected 403, got %d", respWAF.Status)
	}

	// WASM inspect_request blocks DELETE ('D')
	reqDel, _ := http.NewRequest("DELETE", "/item", nil)
	if respDel := app.Test(reqDel); respDel.Status != 403 {
		t.Fatalf("WASM inspect_request expected 403, got %d", respDel.Status)
	}

	// WASM inspect_response blocks response starting with 'S'
	reqSec, _ := http.NewRequest("GET", "/secret", nil)
	if respSec := app.Test(reqSec); respSec.Status != 403 {
		t.Fatalf("WASM inspect_response expected 403, got %d", respSec.Status)
	}
}
