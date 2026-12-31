package vayu

import (
	stdjson "encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
)

// normalizeOracle rewrites the two documented vayu/json forms (see
// file comment) to the go1.27 encoding/json forms for comparison.
func normalizeOracle(got string) string {
	got = strings.ReplaceAll(got, `\ufffd`, "�")
	got = strings.ReplaceAll(got, `\u0008`, `\b`)
	got = strings.ReplaceAll(got, `\u000c`, `\f`)
	return got
}

// Oracle tests: every fast shape must produce byte-identical output
// to encoding/json (HTML escaping on, sorted keys), and shapes the
// fast path declines must fall back to identical bytes too.
//
// Two documented exceptions, where c.JSON deliberately matches the
// pre-existing vayu/json fallback instead of go1.27 encoding/json,
// so the same logical value encodes identically regardless of shape:
// invalid UTF-8 becomes the escape \ufffd (stdlib now emits a
// literal U+FFFD), and \b/\f become \u0008/\u000c (stdlib now uses
// the short escapes). Both forms are equivalent JSON. If vayu/json
// adopts the new stdlib forms, drop normalizeOracle and match it in
// appendJSONString.

func jsonOracleCtx(t *testing.T) (*App, *ctx) {
	t.Helper()
	app := New(Config{Cells: -1})
	c := getCtx(app)
	t.Cleanup(func() { putCtx(c) })
	return app, c
}

func mustStdJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := stdjson.Marshal(v)
	if err != nil {
		t.Fatalf("encoding/json Marshal(%#v): %v", v, err)
	}
	return string(b)
}

func checkJSON(t *testing.T, c *ctx, v any) {
	t.Helper()
	want := mustStdJSON(t, v)
	if err := c.JSON(v); err != nil {
		t.Fatalf("c.JSON(%#v): %v", v, err)
	}
	if got := normalizeOracle(string(c.respBody)); got != want {
		t.Errorf("c.JSON(%#v)\n got %q\nwant %q", v, got, want)
	}
	if c.contentType != "application/json" {
		t.Errorf("c.JSON(%#v) contentType = %q", v, c.contentType)
	}
}

var adversarialStrings = []string{
	"",
	"hello",
	`quote " and backslash \ and slash /`,
	"line\nbreak\ttab\rcarriage",
	"\x00\x01\x02\x07\x08\x0b\x0c\x0e\x1f",
	"\x7f del",
	"<script>alert('x')</script> & <b>",
	"नेपाल काठमाडौं",
	"emoji 😀🎉 combining e\u0301",
	"line\u2028sep para\u2029sep",
	"genuine replacement � char",
	"invalid \xff\xfe bytes",
	"truncated \xe0\xa4 sequence",
	"overlong \xc0\xaf encoding",
	"lone continuation \x80\x80",
	"mixed <&> \"\\\n\x01\xff नेपाल \u2028 end",
}

func TestJSONFastAdversarialStrings(t *testing.T) {
	_, c := jsonOracleCtx(t)
	for _, s := range adversarialStrings {
		checkJSON(t, c, Map{"k": s})
		checkJSON(t, c, map[string]any{"k": s})
		checkJSON(t, c, map[string]string{"k": s})
		checkJSON(t, c, s)
		checkJSON(t, c, Map{s: "v"}) // adversarial key
		checkJSON(t, c, map[string]string{s: "v"})
		// JSONBuilder must escape identically.
		if err := c.JSONBuilder().Str("k", s).Send(); err != nil {
			t.Fatalf("JSONBuilder Str(%q): %v", s, err)
		}
		if got, want := normalizeOracle(string(c.respBody)), mustStdJSON(t, map[string]string{"k": s}); got != want {
			t.Errorf("JSONBuilder Str(%q)\n got %q\nwant %q", s, got, want)
		}
	}
	// Every control character 0x00-0x1f in one string.
	ctrl := make([]byte, 0x20)
	for i := range ctrl {
		ctrl[i] = byte(i)
	}
	checkJSON(t, c, Map{"k": string(ctrl)})
}

func TestJSONFastScalars(t *testing.T) {
	_, c := jsonOracleCtx(t)
	values := []any{
		nil, true, false,
		0, 1, -1, math.MaxInt, math.MinInt,
		int64(math.MaxInt64), int64(math.MinInt64),
		0.0, math.Copysign(0, -1), 1.5, -2.5, 100.0,
		1e20, 1e21, 1.5e21, 123456789.123456789,
		1e-6, 1e-7, 1.5e-7, 5e-324, 1.7976931348623157e308,
		3.141592653589793, 1e15 + 0.5, 1234567.891,
	}
	for _, v := range values {
		checkJSON(t, c, Map{"k": v})
		checkJSON(t, c, v)
	}
	// Mixed scalar map (the small-Map fast shape).
	checkJSON(t, c, Map{"s": "x", "i": 42, "i64": int64(-7), "f": 2.5, "b": true, "n": nil})
	// JSONBuilder float formatting matches too.
	for _, f := range []float64{0, math.Copysign(0, -1), 1e20, 1e21, 1e-7, -2.5} {
		if err := c.JSONBuilder().Float("k", f).Send(); err != nil {
			t.Fatalf("JSONBuilder Float(%v): %v", f, err)
		}
		if got, want := normalizeOracle(string(c.respBody)), mustStdJSON(t, map[string]float64{"k": f}); got != want {
			t.Errorf("JSONBuilder Float(%v) got %q want %q", f, got, want)
		}
	}
}

func TestJSONFastInfNaNError(t *testing.T) {
	_, c := jsonOracleCtx(t)
	for _, f := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
		for _, v := range []any{Map{"k": f}, f, Map{"a": 1, "k": f}, []any{1.0, f}} {
			c.status = 201
			c.contentType = "text/plain"
			c.respBody = nil
			c.bodyStr = "previous"
			if err := c.JSON(v); err == nil {
				t.Errorf("c.JSON(%#v) = nil error, want unsupported-value error", v)
			}
			if c.status != 201 || c.contentType != "text/plain" || c.bodyStr != "previous" {
				t.Errorf("c.JSON(%#v) error mutated response: status=%d ct=%q body=%q",
					v, c.status, c.contentType, c.bodyStr)
			}
		}
		if err := c.JSONBuilder().Float("k", f).Send(); err == nil {
			t.Errorf("JSONBuilder Float(%v).Send() = nil error", f)
		}
		// Builder recovers for the next use.
		if err := c.JSONBuilder().Str("ok", "yes").Send(); err != nil {
			t.Errorf("JSONBuilder after float error: %v", err)
		}
	}
}

func TestJSONFastKeyOrderAndSizes(t *testing.T) {
	_, c := jsonOracleCtx(t)
	// Sorted order at and beyond the stack-array limit (16), and a
	// large map.
	for _, n := range []int{0, 2, 3, 16, 17, 40, 100} {
		m := Map{}
		sm := map[string]string{}
		for i := n - 1; i >= 0; i-- { // insert in reverse order
			k := "k" + strconv.Itoa(i)
			m[k] = i
			sm[k] = strconv.Itoa(i)
		}
		checkJSON(t, c, m)
		checkJSON(t, c, sm)
	}
	// Nil vs empty (encoding/json: null vs {} / []).
	checkJSON(t, c, Map(nil))
	checkJSON(t, c, map[string]any(nil))
	checkJSON(t, c, map[string]string(nil))
	checkJSON(t, c, Map{})
	checkJSON(t, c, map[string]string{})
	checkJSON(t, c, []string(nil))
	checkJSON(t, c, []any(nil))
	checkJSON(t, c, []string{})
	if err := c.JSONMap(nil); err != nil || string(c.respBody) != "null" {
		t.Errorf("JSONMap(nil) = %q, %v; want null", c.respBody, err)
	}
}

func TestJSONFastNestedAndFallback(t *testing.T) {
	_, c := jsonOracleCtx(t)
	checkJSON(t, c, Map{"a": Map{"b": Map{"c": 1}}, "list": []any{1, "x", true, nil, 2.5}})
	checkJSON(t, c, Map{"tags": []string{"a", "<b>", ""}, "empty": []string{}, "none": []string(nil)})
	checkJSON(t, c, Map{"inner": map[string]string{"x": "y"}, "innerAny": map[string]any{"x": 1}})
	checkJSON(t, c, []any{Map{"a": 1}, map[string]string{"b": "c"}, []string{"d"}})
	// Unsupported nested/top-level types fall back for the whole
	// value and still match encoding/json byte-for-byte.
	type payload struct {
		Name string `json:"name"`
		Age  int    `json:"age"`
	}
	checkJSON(t, c, Map{"p": payload{Name: "Sujit", Age: 30}})
	checkJSON(t, c, payload{Name: "a<b", Age: 1})
	checkJSON(t, c, Map{"n": int32(-5), "u": uint64(1 << 63), "f32": float32(1.5)})
	checkJSON(t, c, Map{"ints": []int{1, 2, 3}})
	checkJSON(t, c, []int{4, 5})
}

func TestJSONFastStatusAndContentType(t *testing.T) {
	_, c := jsonOracleCtx(t)
	c.status = 201
	c.contentType = "text/plain" // JSON overwrites, as before
	if err := c.JSON(map[string]string{"hello": "world"}); err != nil {
		t.Fatal(err)
	}
	if c.status != 201 {
		t.Errorf("status = %d, want 201 preserved", c.status)
	}
	if c.contentType != "application/json" || string(c.respBody) != `{"hello":"world"}` {
		t.Errorf("ct=%q body=%q", c.contentType, c.respBody)
	}
	// JSONMap / JSONString unchanged.
	c.status = 202
	if err := c.JSONMap(Map{"id": "42"}); err != nil || c.status != 202 || string(c.respBody) != `{"id":"42"}` {
		t.Errorf("JSONMap: status=%d body=%q err=%v", c.status, c.respBody, err)
	}
	if err := c.JSONString(`{"raw":true}`); err != nil || c.bodyStr != `{"raw":true}` || c.contentType != "application/json" {
		t.Errorf("JSONString: body=%q ct=%q err=%v", c.bodyStr, c.contentType, err)
	}
}

func TestJSONFastEncodeAllocs(t *testing.T) {
	buf := make([]byte, 0, 256)
	single := Map{"hello": "world"}
	three := Map{"q": "x", "page": "1", "limit": "10"}
	sixteen := Map{}
	for i := 0; i < 16; i++ {
		sixteen["k"+strconv.Itoa(i)] = i
	}
	strMap := map[string]string{"q": "x", "page": "1", "limit": "10"}
	cases := []struct {
		name string
		fn   func()
	}{
		{"map-single", func() { buf, _ = encodeMapJSONInto(buf[:0], single) }},
		{"map-three", func() { buf, _ = encodeMapJSONInto(buf[:0], three) }},
		{"map-sixteen", func() { buf, _ = encodeMapJSONInto(buf[:0], sixteen) }},
		{"stringmap-three", func() { buf = encodeStringMapJSONInto(buf[:0], strMap) }},
	}
	for _, tc := range cases {
		if n := testing.AllocsPerRun(100, tc.fn); n != 0 {
			t.Errorf("%s: %v allocs/run, want 0", tc.name, n)
		}
	}
}

// Encode-only benchmarks with prebuilt maps: isolates the encoder
// from the handler's map-literal allocation, which dominates the
// dispatch benchmarks below.
func BenchmarkJSONFastEncode(b *testing.B) {
	buf := make([]byte, 0, 256)
	single := Map{"id": "42"}
	three := Map{"q": "x", "page": "1", "limit": "10"}
	strThree := map[string]string{"q": "x", "page": "1", "limit": "10"}
	b.Run("map-single", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			buf, _ = encodeMapJSONInto(buf[:0], single)
		}
	})
	b.Run("map-three", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			buf, _ = encodeMapJSONInto(buf[:0], three)
		}
	})
	b.Run("stringmap-three", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			buf = encodeStringMapJSONInto(buf[:0], strThree)
		}
	})
	_ = buf
}

// Dispatch benchmarks for the fh/Fiber handler shape
// (map[string]string literal) and the 3-key query shape.
func BenchmarkDispatchJSONStringMap(b *testing.B) {
	app := New(Config{Cells: -1})
	app.Get("/", func(c Ctx) error { return c.JSON(map[string]string{"hello": "world"}) })
	app.Get("/users/:id", func(c Ctx) error {
		return c.JSON(map[string]string{"id": c.Params("id")})
	})
	app.Get("/query", func(c Ctx) error {
		return c.JSON(Map{"q": c.Query("q"), "page": c.Query("page"), "limit": c.Query("limit")})
	})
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
	b.Run("static-stringmap", func(b *testing.B) { run(b, "/") })
	b.Run("param-stringmap", func(b *testing.B) { run(b, "/users/42") })
	b.Run("query-3key-map", func(b *testing.B) { run(b, "/query") })
}
