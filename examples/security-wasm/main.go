package main

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares"
)

//go:embed static/index.html static/app.js
var staticFS embed.FS

type CreateOrderReq struct {
	Item   string  `json:"item"`
	Amount float64 `json:"amount"`
}

func (r CreateOrderReq) Validate() error {
	if r.Item == "" {
		return errors.New("item is required")
	}
	if r.Amount <= 0 {
		return errors.New("amount must be positive")
	}
	return nil
}

type CreateOrderRes struct {
	OrderID string  `json:"order_id"`
	Item    string  `json:"item"`
	Amount  float64 `json:"amount"`
	Status  string  `json:"status"`
}

func newSecurityApp() (*vayu.App, []byte) {
	// Stdout ("stdout") format with time.DateTime ("2006-01-02 15:04:05")
	logger := vayu.NewStructuredLoggerWithConfig(
		vayu.WithLogLevel(vayu.LogInfo),
		vayu.WithLogFormat("stdout"),
		vayu.WithLogTimeFormat(time.DateTime),
		vayu.WithLogUTC(false),
	)

	app := vayu.New(vayu.Config{
		AppName:        "vayu-security-wasm",
		MaxConns:       10000,
		MaxInFlight:    2000,
		MaxGoroutines:  5000,
		MaxHeapBytes:   1 << 30,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   15 * time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 32 << 10,
		MaxBodyBytes:   2 << 20,
	}).UseLogger(logger).SetErrorOptions(vayu.ErrorOptions{
		Environment:      vayu.EnvProduction,
		ProblemTypeBase:  "https://errors.example.com",
		IncludeRequestID: true,
		IncludeTimestamp: true,
		IncludeInstance:  true,
		LogInternal:      false,
	})

	wasmBytes := buildPolicyWasm()
	wasmMod, err := vayu.LoadWasm(wasmBytes)
	if err != nil {
		log.Fatalf("load wasm policy: %v", err)
	}

	// Dynamic asset manifest: works identically with os.DirFS("./dist") for React/Vite or embed.FS
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("sub static fs: %v", err)
	}
	manifest, err := vayu.BuildStaticManifest(subFS, "/security.wasm", "/app.js")
	if err != nil {
		log.Fatalf("build static manifest: %v", err)
	}

	ipRep := middlewares.NewIPReputationStore(5, 10*time.Minute)

	app.Use(
		middlewares.Recover(),
		middlewares.RequestID(),
		middlewares.CorrelationID(),
		app.RequestLogger(vayu.RequestLoggerFormat("stdout"), vayu.RequestLoggerTimeFormat(time.DateTime)),
		middlewares.Timeout(5*time.Second),
		middlewares.LoadShed(middlewares.LoadShedMaxInFlight(2000)),
		middlewares.IPReputation(ipRep),
		middlewares.EarlyData(),
		middlewares.Decompress(middlewares.DecompressMaxBytes(2<<20)),
		middlewares.SecurityHeaders(middlewares.SecurityHeadersConfig{
			CSP: manifest.CSP,
		}),
		vayu.WasmSecurity(vayu.WasmSecurityConfig{
			Module:             wasmMod,
			FuelLimit:          500_000,
			MemoryCap:          2 << 20,
			BuiltinWAF:         true,
			SetSecurityHeaders: true,
		}),
	)

	// Dynamically serve static frontend + /security.wasm + /wasm/integrity.json with SRI injection
	app.MountStaticSecured("/", manifest, struct {
		Path string
		Data []byte
	}{Path: "/security.wasm", Data: wasmBytes})

	// ECDH P-256 ephemeral session store bound to dynamic WASM & JS hashes
	wasmSessions := vayu.NewWasmSessionStore(15*time.Minute, manifest.WasmSHA256, manifest.MainJSSHA)
	app.Post("/wasm/handshake", vayu.WasmHandshakeHandler(wasmSessions))

	// Cryptographically secured endpoints: ONLY valid WASM client requests accepted!
	// Encrypts/signs both request and response, blocks MITM tampering & replay.
	wasmAuth := vayu.WasmClientAuth(vayu.WasmClientAuthConfig{
		Module:          wasmMod,
		Sessions:        wasmSessions,
		Window:          60 * time.Second,
		EncryptResponse: true,
	})
	app.Route("POST", "/api/orders").Use(wasmAuth).Then(func(c vayu.Ctx) error {
		var req CreateOrderReq
		if err := c.BindJSON(&req); err != nil {
			return vayu.NewError("bad_request", "invalid JSON payload").WithCause(err)
		}
		if err := req.Validate(); err != nil {
			return vayu.NewError("validation", err.Error())
		}
		return c.JSON(CreateOrderRes{
			OrderID: "ord_1001",
			Item:    req.Item,
			Amount:  req.Amount,
			Status:  "created",
		})
	})

	// Standard typed endpoint & security test endpoints
	vayu.HandlePost(app, "/orders", func(c vayu.Ctx, req CreateOrderReq) (CreateOrderRes, error) {
		return CreateOrderRes{
			OrderID: "ord_1001",
			Item:    req.Item,
			Amount:  req.Amount,
			Status:  "created",
		}, nil
	})
	app.Delete("/orders/:id", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"deleted": c.Params("id")})
	})
	app.Get("/files/*path", func(c vayu.Ctx) error {
		return c.SendString("ok")
	})
	app.Get("/healthz", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"status": "ok"})
	})
	app.Get("/leak", func(c vayu.Ctx) error {
		return c.SendString("SECRET-TOKEN")
	})

	app.Route("POST", "/webhooks/stripe").
		Use(middlewares.WebhookVerify("whsec_demo"), middlewares.ReplayGuard()).
		Then(func(c vayu.Ctx) error {
			return c.JSON(vayu.Map{"received": true})
		})

	middlewares.MountPprof(app)
	return app, wasmBytes
}

func main() {
	app, _ := newSecurityApp()
	go func() {
		if err := app.Listen(":8080"); err != nil {
			log.Printf("listen: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = app.Shutdown(ctx)
}

// buildPolicyWasm produces a standard WebAssembly module valid in both vayu and browsers:
// - ZERO static secrets embedded (keys are injected at runtime via set_session_key after ECDH P-256)
// - Exports: "memory", "inspect_request", "inspect_response", "xor_crypt", "mac_tag", "mac_tag_hi", "set_session_key"
func buildPolicyWasm() []byte {
	var w bytes.Buffer
	w.Write([]byte("\x00asm\x01\x00\x00\x00"))

	// Type section (1):
	// type 0: (i32, i32) -> i32
	// type 1: (i32, i32, i32) -> i32
	// type 2: (i32, i32, i32, i32) -> ()
	// type 3: (i32, i32, i32, i32) -> i32
	var typeSec bytes.Buffer
	typeSec.WriteByte(4)
	typeSec.Write([]byte{0x60, 2, 0x7f, 0x7f, 1, 0x7f})
	typeSec.Write([]byte{0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	typeSec.Write([]byte{0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0})
	typeSec.Write([]byte{0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	writeSec(&w, 1, typeSec.Bytes())

	// Function section (3): 6 funcs
	writeSec(&w, 3, []byte{6, 0, 1, 2, 3, 3, 2})

	// Memory section (5): 1 memory, min 1 page
	writeSec(&w, 5, []byte{1, 0x00, 0x01})

	// Export section (7): memory + 6 functions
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

	// Code section (10)
	// func 0: inspect_request(ptr, len) -> i32
	f0 := encodeFuncBody(nil, func(b *bytes.Buffer) {
		b.Write([]byte{0x20, 0x00, 0x2d, 0x00, 0x00}) // local.get 0; i32.load8_u
		emitI32Const(b, 'D')
		b.Write([]byte{0x46, 0x04, 0x7f}) // i32.eq; if (result i32)
		emitI32Const(b, 403)
		b.WriteByte(0x05)
		emitI32Const(b, 0)
		b.WriteByte(0x0b)
	})
	// func 1: inspect_response(status, ptr, len) -> i32
	f1 := encodeFuncBody(nil, func(b *bytes.Buffer) {
		b.Write([]byte{0x20, 0x01, 0x2d, 0x00, 0x00}) // local.get 1; i32.load8_u
		emitI32Const(b, 'S')
		b.Write([]byte{0x46, 0x04, 0x7f})
		emitI32Const(b, 403)
		b.WriteByte(0x05)
		emitI32Const(b, 0)
		b.WriteByte(0x0b)
	})
	// func 2: xor_crypt(ptr=0, len=1, nonce=2, ts=3) -> ()
	// locals: i=4, s=5, sec0=6
	f2 := encodeFuncBody([]byte{3, 0x7f}, func(b *bytes.Buffer) {
		// sec0 = mem[256]
		emitI32Const(b, 256)
		b.Write([]byte{0x28, 0x02, 0x00, 0x21, 0x06})
		// i = 0
		emitI32Const(b, 0)
		b.Write([]byte{0x21, 0x04})
		// block { loop { if i >= len break; ... } }
		b.Write([]byte{0x02, 0x40, 0x03, 0x40})
		b.Write([]byte{0x20, 0x04, 0x20, 0x01, 0x4e, 0x0d, 0x01}) // i >= len -> br_if 1
		// s = (nonce ^ sec0) + ts*0x9e3779b1 + i*0x85ebca6b
		b.Write([]byte{0x20, 0x02, 0x20, 0x06, 0x73}) // nonce ^ sec0
		b.Write([]byte{0x20, 0x03})
		emitI32Const(b, -0x61c8864f) // 0x9e3779b1
		b.Write([]byte{0x6c, 0x6a})  // * +
		b.Write([]byte{0x20, 0x04})
		emitI32Const(b, -0x7a143595) // 0x85ebca6b
		b.Write([]byte{0x6c, 0x6a})
		b.Write([]byte{0x22, 0x05}) // local.tee 5 (s)
		// s = (s ^ (s >> 13)) * 0xc2b2ae35
		b.Write([]byte{0x20, 0x05})
		emitI32Const(b, 13)
		b.Write([]byte{0x76, 0x73}) // shr_u, xor
		emitI32Const(b, -0x3d4d51cb) // 0xc2b2ae35
		b.Write([]byte{0x6c, 0x22, 0x05})
		// s = s ^ (s >> 16)
		b.Write([]byte{0x20, 0x05})
		emitI32Const(b, 16)
		b.Write([]byte{0x76, 0x73, 0x21, 0x05})
		// mem[ptr + i] ^= (s & 0xff)
		b.Write([]byte{0x20, 0x00, 0x20, 0x04, 0x6a}) // addr = ptr + i
		b.Write([]byte{0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00})
		b.Write([]byte{0x20, 0x05})
		emitI32Const(b, 0xff)
		b.Write([]byte{0x71, 0x73})       // byte ^ (s & 0xff)
		b.Write([]byte{0x3a, 0x00, 0x00}) // i32.store8
		// i++
		b.Write([]byte{0x20, 0x04})
		emitI32Const(b, 1)
		b.Write([]byte{0x6a, 0x21, 0x04})
		b.Write([]byte{0x0c, 0x00, 0x0b, 0x0b}) // br 0; end loop; end block
	})

	// func 3: mac_tag(ptr=0, len=1, nonce=2, ts=3) -> i32
	f3 := buildMacFunc(256, 260, 0x01000193, -0x7a143595)
	// func 4: mac_tag_hi(ptr=0, len=1, nonce=2, ts=3) -> i32
	f4 := buildMacFunc(264, 268, -0x7a143595, -0x3d4d51cb)
	// func 5: set_session_key(k0, k1, k2, k3) -> ()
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
	// locals: i=4, h=5
	return encodeFuncBody([]byte{2, 0x7f}, func(b *bytes.Buffer) {
		// h = mem[offA] ^ mem[offB] ^ nonce ^ ts
		emitI32Const(b, offA)
		b.Write([]byte{0x28, 0x02, 0x00})
		emitI32Const(b, offB)
		b.Write([]byte{0x28, 0x02, 0x00, 0x73})
		b.Write([]byte{0x20, 0x02, 0x73, 0x20, 0x03, 0x73, 0x21, 0x05})
		// i = 0
		emitI32Const(b, 0)
		b.Write([]byte{0x21, 0x04})
		b.Write([]byte{0x02, 0x40, 0x03, 0x40})
		b.Write([]byte{0x20, 0x04, 0x20, 0x01, 0x4e, 0x0d, 0x01})
		// h = (h ^ mem[ptr+i]) * prime1
		b.Write([]byte{0x20, 0x05, 0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00, 0x73})
		emitI32Const(b, prime1)
		b.Write([]byte{0x6c, 0x21, 0x05})
		// i++
		b.Write([]byte{0x20, 0x04})
		emitI32Const(b, 1)
		b.Write([]byte{0x6a, 0x21, 0x04})
		b.Write([]byte{0x0c, 0x00, 0x0b, 0x0b})
		// avalanche: h = (h ^ (h >> 15)) * prime2; h = h ^ (h >> 13)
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
		body.WriteByte(1) // 1 local decl group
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
