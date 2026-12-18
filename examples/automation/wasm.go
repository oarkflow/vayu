package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log"
	"os"
	"strings"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
)

func setupWasmSecurity(app *vayu.App, publicDir string) vayu.Middleware {
	wasmBytes := buildPolicyWasm()
	wasmMod, err := vayu.LoadWasm(wasmBytes)
	if err != nil {
		log.Fatalf("load wasm policy: %v", err)
	}

	manifest, err := vayu.BuildStaticManifest(os.DirFS(publicDir), "/assets/security.wasm", "/app.js")
	if err != nil {
		log.Fatalf("build static manifest: %v", err)
	}
	sum := sha256.Sum256(wasmBytes)
	manifest.WasmPath = "/assets/security.wasm"
	manifest.WasmSHA256 = hex.EncodeToString(sum[:])
	manifest.Assets["/assets/security.wasm"] = vayu.AssetIntegrity{
		Path:   "/assets/security.wasm",
		SHA256: manifest.WasmSHA256,
		SRI:    "sha256-" + base64.StdEncoding.EncodeToString(sum[:]),
	}

	app.Use(vayu.WasmSecurity(vayu.WasmSecurityConfig{
		MiddlewareBaseConfig: vayu.MiddlewareBaseConfig{
			Skip: func(c vayu.Ctx) bool {
				return strings.HasPrefix(c.Path(), "/admin/")
			},
		},
		Module:             wasmMod,
		FuelLimit:          500_000,
		MemoryCap:          2 << 20,
		BuiltinWAF:         true,
		SetSecurityHeaders: true,
	}))

	app.Get("/assets/security.wasm", func(c vayu.Ctx) error {
		c.SetContentType("application/wasm")
		return c.SendBytes(wasmBytes)
	})
	app.Get("/wasm/integrity.json", func(c vayu.Ctx) error {
		c.SetContentType("application/json")
		b, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		return c.SendBytes(b)
	})

	wasmSessions := vayu.NewWasmSessionStore(15*time.Minute, manifest.WasmSHA256, manifest.MainJSSHA)
	app.Post("/wasm/handshake", vayu.WasmHandshakeHandler(wasmSessions))

	return vayu.WasmClientAuth(vayu.WasmClientAuthConfig{
		Module:          wasmMod,
		Sessions:        wasmSessions,
		Window:          60 * time.Second,
		EncryptResponse: true,
	})
}

// buildPolicyWasm produces a standard WebAssembly module valid in both vayu and browsers:
// - ZERO static secrets embedded (keys are injected at runtime via set_session_key after ECDH P-256)
// - Exports: "memory", "inspect_request", "inspect_response", "xor_crypt", "mac_tag", "mac_tag_hi", "set_session_key"
func buildPolicyWasm() []byte {
	var w bytes.Buffer
	w.Write([]byte("\x00asm\x01\x00\x00\x00"))

	var typeSec bytes.Buffer
	typeSec.WriteByte(4)
	typeSec.Write([]byte{0x60, 2, 0x7f, 0x7f, 1, 0x7f})
	typeSec.Write([]byte{0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	typeSec.Write([]byte{0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0})
	typeSec.Write([]byte{0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	writeSec(&w, 1, typeSec.Bytes())

	writeSec(&w, 3, []byte{6, 0, 1, 2, 3, 3, 2})
	writeSec(&w, 5, []byte{1, 0x00, 0x01})

	var expSec bytes.Buffer
	expSec.WriteByte(7)
	writeExport(&expSec, "memory", 0x02, 0)
	writeExport(&expSec, "inspect_request", 0x00, 0)
	writeExport(&expSec, "inspect_response", 0x00, 1)
	writeExport(&expSec, "xor_crypt", 0x00, 2)
	writeExport(&expSec, "mac_tag", 0x00, 3)
	writeExport(&expSec, "mac_tag_hi", 0x00, 4)
	writeExport(&expSec, "set_session_key", 0x00, 5)
	writeSec(&w, 7, expSec.Bytes())

	f0 := encodeFuncBody(nil, func(b *bytes.Buffer) {
		b.Write([]byte{0x20, 0x00, 0x2d, 0x00, 0x00})
		emitI32Const(b, 'D')
		b.Write([]byte{0x46, 0x04, 0x7f})
		emitI32Const(b, 403)
		b.WriteByte(0x05)
		emitI32Const(b, 0)
		b.WriteByte(0x0b)
	})
	f1 := encodeFuncBody(nil, func(b *bytes.Buffer) {
		b.Write([]byte{0x20, 0x01, 0x2d, 0x00, 0x00})
		emitI32Const(b, 'S')
		b.Write([]byte{0x46, 0x04, 0x7f})
		emitI32Const(b, 403)
		b.WriteByte(0x05)
		emitI32Const(b, 0)
		b.WriteByte(0x0b)
	})
	f2 := encodeFuncBody([]byte{3, 0x7f}, func(b *bytes.Buffer) {
		emitI32Const(b, 256)
		b.Write([]byte{0x28, 0x02, 0x00, 0x21, 0x06})
		emitI32Const(b, 0)
		b.Write([]byte{0x21, 0x04})
		b.Write([]byte{0x02, 0x40, 0x03, 0x40})
		b.Write([]byte{0x20, 0x04, 0x20, 0x01, 0x4e, 0x0d, 0x01})
		b.Write([]byte{0x20, 0x02, 0x20, 0x06, 0x73})
		b.Write([]byte{0x20, 0x03})
		emitI32Const(b, -0x61c8864f)
		b.Write([]byte{0x6c, 0x6a})
		b.Write([]byte{0x20, 0x04})
		emitI32Const(b, -0x7a143595)
		b.Write([]byte{0x6c, 0x6a})
		b.Write([]byte{0x22, 0x05})
		b.Write([]byte{0x20, 0x05})
		emitI32Const(b, 13)
		b.Write([]byte{0x76, 0x73})
		emitI32Const(b, -0x3d4d51cb)
		b.Write([]byte{0x6c, 0x22, 0x05})
		b.Write([]byte{0x20, 0x05})
		emitI32Const(b, 16)
		b.Write([]byte{0x76, 0x73, 0x21, 0x05})
		b.Write([]byte{0x20, 0x00, 0x20, 0x04, 0x6a})
		b.Write([]byte{0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00})
		b.Write([]byte{0x20, 0x05})
		emitI32Const(b, 0xff)
		b.Write([]byte{0x71, 0x73})
		b.Write([]byte{0x3a, 0x00, 0x00})
		b.Write([]byte{0x20, 0x04})
		emitI32Const(b, 1)
		b.Write([]byte{0x6a, 0x21, 0x04})
		b.Write([]byte{0x0c, 0x00, 0x0b, 0x0b})
	})
	f3 := buildMacFunc(256, 260, 0x01000193, -0x7a143595)
	f4 := buildMacFunc(264, 268, -0x7a143595, -0x3d4d51cb)
	f5 := encodeFuncBody(nil, func(b *bytes.Buffer) {
		for idx := int32(0); idx < 4; idx++ {
			emitI32Const(b, 256+idx*4)
			b.Write([]byte{0x20, byte(idx), 0x36, 0x02, 0x00})
		}
	})

	var codeSec bytes.Buffer
	codeSec.WriteByte(6)
	for _, fn := range [][]byte{f0, f1, f2, f3, f4, f5} {
		codeSec.Write(uleb(uint32(len(fn))))
		codeSec.Write(fn)
	}
	writeSec(&w, 10, codeSec.Bytes())
	return w.Bytes()
}

func buildMacFunc(offA, offB int32, prime1, prime2 int32) []byte {
	return encodeFuncBody([]byte{2, 0x7f}, func(b *bytes.Buffer) {
		emitI32Const(b, offA)
		b.Write([]byte{0x28, 0x02, 0x00})
		emitI32Const(b, offB)
		b.Write([]byte{0x28, 0x02, 0x00, 0x73})
		b.Write([]byte{0x20, 0x02, 0x73, 0x20, 0x03, 0x73, 0x21, 0x05})
		emitI32Const(b, 0)
		b.Write([]byte{0x21, 0x04})
		b.Write([]byte{0x02, 0x40, 0x03, 0x40})
		b.Write([]byte{0x20, 0x04, 0x20, 0x01, 0x4e, 0x0d, 0x01})
		b.Write([]byte{0x20, 0x05, 0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00, 0x73})
		emitI32Const(b, prime1)
		b.Write([]byte{0x6c, 0x21, 0x05})
		b.Write([]byte{0x20, 0x04})
		emitI32Const(b, 1)
		b.Write([]byte{0x6a, 0x21, 0x04})
		b.Write([]byte{0x0c, 0x00, 0x0b, 0x0b})
		b.Write([]byte{0x20, 0x05, 0x20, 0x05})
		emitI32Const(b, 15)
		b.Write([]byte{0x76, 0x73})
		emitI32Const(b, prime2)
		b.Write([]byte{0x6c, 0x22, 0x05})
		b.Write([]byte{0x20, 0x05})
		emitI32Const(b, 13)
		b.Write([]byte{0x76, 0x73})
	})
}

func encodeFuncBody(locals []byte, fn func(*bytes.Buffer)) []byte {
	var body bytes.Buffer
	if len(locals) == 0 {
		body.WriteByte(0)
	} else {
		body.WriteByte(1)
		body.Write(locals)
	}
	fn(&body)
	body.WriteByte(0x0b)
	return body.Bytes()
}

func writeExport(b *bytes.Buffer, name string, kind, idx byte) {
	b.WriteByte(byte(len(name)))
	b.WriteString(name)
	b.WriteByte(kind)
	b.WriteByte(idx)
}

func emitI32Const(b *bytes.Buffer, v int32) {
	b.WriteByte(0x41)
	b.Write(sleb32(v))
}

func sleb32(v int32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			out = append(out, b)
			break
		}
		out = append(out, b|0x80)
	}
	return out
}

func uleb(v uint32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			break
		}
	}
	return out
}

func writeSec(w *bytes.Buffer, id byte, payload []byte) {
	w.WriteByte(id)
	w.Write(uleb(uint32(len(payload))))
	w.Write(payload)
}
