package vayu

import (
	"bufio"
	"bytes"
	"testing"
)

func BenchmarkDispatchJSON(b *testing.B) {
	app := New(Config{Cells: -1})
	app.Get("/", func(c Ctx) error { return c.JSON(Map{"hello": "world"}) })
	app.Get("/users/:id", func(c Ctx) error {
		return c.JSON(Map{"id": c.Params("id")})
	})
	b.Run("static-json", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c := getCtx(app)
			c.method = "GET"
			c.path = "/"
			app.dispatch(c)
			putCtx(c)
		}
	})
	b.Run("param-json", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c := getCtx(app)
			c.method = "GET"
			c.path = "/users/42"
			app.dispatch(c)
			putCtx(c)
		}
	})
	b.Run("write-response", func(b *testing.B) {
		b.ReportAllocs()
		var sink bytes.Buffer
		bw := bufio.NewWriter(&sink)
		for i := 0; i < b.N; i++ {
			c := getCtx(app)
			c.method = "GET"
			c.path = "/"
			app.dispatch(c)
			sink.Reset()
			bw.Reset(&sink)
			_ = app.writeResponse(bw, c, true)
			_ = bw.Flush()
			putCtx(c)
		}
	})
	b.Run("parse-request", func(b *testing.B) {
		b.ReportAllocs()
		raw := []byte("GET /users/42?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\nAccept: application/json\r\n\r\n")
		for i := 0; i < b.N; i++ {
			c, _, _, complete, err := app.parseBuffered(nil, raw)
			if err != nil || !complete {
				b.Fatalf("parse: %v complete=%v", err, complete)
			}
			putCtx(c)
		}
	})
}

func BenchmarkZeroAlloc(b *testing.B) {
	app := New(Config{Cells: -1})
	app.Get("/", func(c Ctx) error {
		return c.JSONBuilder().Str("hello", "world").Send()
	})
	app.Get("/users/:id", func(c Ctx) error {
		return c.JSONBuilder().Str("id", c.Params("id")).Send()
	})
	app.Get("/text", func(c Ctx) error { return c.SendString("hello") })
	run := func(b *testing.B, path string) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c := getCtx(app)
			c.method = "GET"
			c.path = path
			app.dispatch(c)
			putCtx(c)
		}
	}
	b.Run("static-jsonbuilder", func(b *testing.B) { run(b, "/") })
	b.Run("param-jsonbuilder", func(b *testing.B) { run(b, "/users/42") })
	b.Run("static-text", func(b *testing.B) { run(b, "/text") })
	b.Run("full-cycle", func(b *testing.B) {
		// parse + dispatch + write, reactor path
		b.ReportAllocs()
		raw := []byte("GET /users/42 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\nAccept: application/json\r\n\r\n")
		var sink bytes.Buffer
		bw := bufio.NewWriter(&sink)
		for i := 0; i < b.N; i++ {
			c, _, keepAlive, complete, err := app.parseBuffered(nil, raw)
			if err != nil || !complete {
				b.Fatalf("parse: %v", err)
			}
			app.dispatch(c)
			sink.Reset()
			bw.Reset(&sink)
			_ = app.writeResponse(bw, c, keepAlive)
			_ = bw.Flush()
			putCtx(c)
		}
	})
}
