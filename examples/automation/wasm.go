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

	// Cooperative-client obfuscation only, NOT attestation.
	return vayu.CooperativeClientAuth(vayu.WasmClientAuthConfig{
		Sessions:        wasmSessions,
		Window:          60 * time.Second,
		EncryptResponse: true,
	})
}

// buildPolicyWasm produces a standard WebAssembly module valid in both vayu and browsers:
// buildPolicyWasm produces the server-side policy module only
// (inspect_request/inspect_response). Client signing/encryption is
// standard WebCrypto HKDF+HMAC-SHA256+AES-GCM — no custom XOR/MAC.
func buildPolicyWasm() []byte {
	var w bytes.Buffer
	w.Write([]byte("\x00asm\x01\x00\x00\x00"))
	var typeSec bytes.Buffer
	typeSec.WriteByte(2)
	typeSec.Write([]byte{0x60, 2, 0x7f, 0x7f, 1, 0x7f})
	typeSec.Write([]byte{0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	writeSec(&w, 1, typeSec.Bytes())
	writeSec(&w, 3, []byte{2, 0, 1})
	writeSec(&w, 5, []byte{1, 0x00, 0x01})
	var expSec bytes.Buffer
	expSec.WriteByte(3)
	writeExport(&expSec, "memory", 0x02, 0)
	writeExport(&expSec, "inspect_request", 0x00, 0)
	writeExport(&expSec, "inspect_response", 0x00, 1)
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
	var codeSec bytes.Buffer
	codeSec.WriteByte(2)
	for _, fn := range [][]byte{f0, f1} {
		codeSec.Write(uleb(uint32(len(fn))))
		codeSec.Write(fn)
	}
	writeSec(&w, 10, codeSec.Bytes())
	return w.Bytes()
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
