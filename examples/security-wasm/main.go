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
	"github.com/oarkflow/vayu/mw"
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

	ipRep := mw.NewIPReputationStore(5, 10*time.Minute)

	app.Use(
		mw.Recover(),
		mw.RequestID(),
		mw.CorrelationID(),
		app.RequestLogger(vayu.RequestLoggerFormat("stdout"), vayu.RequestLoggerTimeFormat(time.DateTime)),
		mw.Timeout(5*time.Second),
		mw.LoadShed(mw.LoadShedMaxInFlight(2000)),
		mw.IPReputation(ipRep),
		mw.EarlyData(),
		mw.Decompress(mw.DecompressMaxBytes(2<<20)),
		mw.SecurityHeaders(mw.SecurityHeadersConfig{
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

	// Cooperative-client endpoints (NOT attestation: any client can do
	// this handshake; it is obfuscation/replay resistance only, TLS is
	// the transport security). v2: HKDF + HMAC-SHA256 + AES-256-GCM.
	wasmAuth := vayu.CooperativeClientAuth(vayu.WasmClientAuthConfig{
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
		Use(mw.WebhookVerify("whsec_demo"), mw.ReplayGuard()).
		Then(func(c vayu.Ctx) error {
			return c.JSON(vayu.Map{"received": true})
		})

	mw.MountPprof(app)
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
