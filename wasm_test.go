package vayu

import "testing"

// (module (func (export "add") (param i32 i32) (result i32)
//
//	 local.get 0 local.get 1 i32.add)
//	(func (export "sum") (param i32) (result i32) ;; loop sum 1..n
//	 (local i32 i32) ... ))
var addModule = []byte{
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
	0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, // type
	0x03, 0x02, 0x01, 0x00, // func
	0x07, 0x07, 0x01, 0x03, 'a', 'd', 'd', 0x00, 0x00, // export
	0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b, // code
}

func TestWasmAdd(t *testing.T) {
	m, err := LoadWasm(addModule)
	if err != nil {
		t.Fatal(err)
	}
	rt := &WasmRuntime{}
	res, err := rt.Call(m, "add", 40, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0] != 42 {
		t.Fatalf("expected 42, got %v", res)
	}
}
