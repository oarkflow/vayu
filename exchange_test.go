package vayu

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestValidateArchitectureCapability(t *testing.T) {
	app := New(Config{Protocols: HTTP1})
	app.Get("/x", func(c Ctx) error { return c.SendString("x") }).Require(CapRetained)
	if err := app.ValidateArchitecture(); err == nil {
		t.Fatal("expected capability validation to fail for retained on http1-only")
	}
	app2 := New(Config{Protocols: HTTP1 | MQTTProto})
	app2.Get("/x", func(c Ctx) error { return c.SendString("x") }).Require(CapRetained)
	if err := app2.ValidateArchitecture(); err != nil {
		t.Fatalf("expected pass with mqtt enabled: %v", err)
	}
}

func TestMiddlewareOrderWiredIntoStartup(t *testing.T) {
	forceUnfreezeRegistries() // earlier tests may leak a serving app
	RegisterMiddlewareMeta(MiddlewareMeta{Name: "v7-auth", After: []string{"v7-logger"}})
	app := New()
	pass := func(next Handler) Handler { return next }
	app.UseNamed("v7-auth", pass)
	app.UseNamed("v7-logger", pass)
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if err := app.Start("127.0.0.1:0"); err == nil {
		_ = app.Shutdown(context.Background())
		t.Fatal("expected Start to reject misordered middleware")
	}
}

func TestRegistryFreezeWhileServing(t *testing.T) {
	forceUnfreezeRegistries()
	app := New()
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown(context.Background())
	if !RegistriesFrozen() {
		t.Fatal("registries should be frozen while serving")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("RegisterCodec while serving should panic")
		}
	}()
	RegisterCodec(XMLCodec{})
}

func TestDispatchExchangeSameHandler(t *testing.T) {
	app := New()
	app.Post("/echo", func(c Ctx) error {
		return c.JSON(Map{"proto": c.Protocol(), "op": c.Operation(), "body": string(c.Body())})
	})
	resp := app.DispatchExchange(context.Background(), ExchangeRequest{
		Protocol: "coap", Operation: "POST", Target: "/echo", Body: []byte("hi"),
		Principal: Principal{ID: "dev1", Authenticated: true},
	})
	if resp.Status != 200 || !strings.Contains(string(resp.Body), `"proto":"coap"`) {
		t.Fatalf("bad exchange resp: %d %s", resp.Status, resp.Body)
	}
}

func TestPerRouteStreaming(t *testing.T) {
	app := New() // global StreamRequestBody OFF
	app.Post("/upload", func(c Ctx) error {
		b, err := io.ReadAll(c.BodyReader())
		if err != nil {
			return err
		}
		return c.SendString(string(b))
	}).Streaming()
	app.Post("/plain", func(c Ctx) error { return c.SendString(string(c.Body())) })
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown(context.Background())
	for _, path := range []string{"/upload", "/plain"} {
		resp, err := http.Post("http://"+app.Addr()+path, "text/plain", strings.NewReader("streamed-body"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "streamed-body" {
			t.Fatalf("%s body=%q", path, b)
		}
	}
}

func TestCBORCodecRoundTrip(t *testing.T) {
	c := CodecFor("application/cbor")
	if c == nil {
		t.Fatal("cbor codec not registered")
	}
	in := map[string]any{"name": "vayu", "n": int64(42), "f": 1.5, "ok": true,
		"list": []any{int64(1), "two"}, "nested": map[string]any{"x": int64(-3)}}
	data, err := c.Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := c.Decode(data, &out); err != nil {
		t.Fatal(err)
	}
	if out["name"] != "vayu" || out["n"] != int64(42) || out["f"] != 1.5 || out["ok"] != true {
		t.Fatalf("roundtrip mismatch: %#v", out)
	}
}

func TestCanonicalErrorMapping(t *testing.T) {
	if GRPCCodeFor(Err(404, "x")) != 5 || CoAPCodeFor(Err(404, "x")) != 0x84 ||
		MQTTReasonFor(Err(401, "x")) != 0x87 || GRPCCodeFor(Err(429, "x")) != 8 {
		t.Fatal("error mapping wrong")
	}
}
