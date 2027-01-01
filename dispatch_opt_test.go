package vayu

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// Differential tests for the ctx last-route memo + small-array lookup
// tiers: the same request sequence through one reused ctx must produce
// identical outcomes with memo on, memo off, and route cache off.

type dispatchOutcome struct {
	pattern string
	params  string
	status  int
	body    string
	allow   string
}

func buildMemoApp(memo, cache bool) (*App, *[]dispatchOutcome) {
	app := New(Config{Cells: -1})
	if !memo {
		app.SetRouteMemoEnabled(false)
	}
	if !cache {
		disableCache(app)
	}
	out := &[]dispatchOutcome{}
	rec := func(pattern string) Handler {
		return func(c Ctx) error {
			cc := c.(*ctx)
			var ps []string
			for _, p := range cc.params {
				ps = append(ps, p.key+"="+p.val)
			}
			*out = append(*out, dispatchOutcome{pattern: pattern, params: strings.Join(ps, ",")})
			return c.SendString(pattern)
		}
	}
	app.Get("/", rec("/"))
	app.Get("/text", rec("/text"))
	app.Get("/users/new", rec("/users/new"))
	app.Get("/users/:id", rec("/users/:id"))
	app.Post("/users/only-post", rec("POST /users/only-post"))
	app.Get("/users/:id/posts/:slug", rec("/users/:id/posts/:slug"))
	app.Get("/files/*path", rec("/files/*path"))
	app.Get("/opt/:id?", rec("/opt/:id?"))
	return app, out
}

func runDispatchSeq(app *App, out *[]dispatchOutcome, seq [][3]string) []dispatchOutcome {
	c := newCtx(app)
	var res []dispatchOutcome
	for _, tc := range seq {
		method, host, path := tc[0], tc[1], tc[2]
		// Reset per-request state the way putCtx+parse would, keeping
		// only the memo (that retention is what is under test).
		memoRouter, memoRoute, memoTmpl := c.memoRouter, c.memoRoute, c.memoTmpl
		memoGen, memoMethod, memoPath := c.memoGen, c.memoMethod, c.memoPath
		*c = ctx{app: app, headers: map[string][]string{}, respHeader: map[string][]string{},
			status: 200, stateMu: c.stateMu,
			memoRouter: memoRouter, memoRoute: memoRoute, memoTmpl: memoTmpl,
			memoGen: memoGen, memoMethod: memoMethod, memoPath: memoPath}
		c.method, c.host, c.path = method, host, path
		before := len(*out)
		app.dispatch(c)
		o := dispatchOutcome{status: c.status, body: c.bodyStr}
		if len(*out) > before {
			o.pattern = (*out)[before].pattern
			o.params = (*out)[before].params
		}
		if vs := c.respHeader["Allow"]; len(vs) > 0 {
			o.allow = vs[0]
		}
		res = append(res, o)
	}
	return res
}

func TestDispatchMemoDifferential(t *testing.T) {
	seq := [][3]string{
		{"GET", "", "/text"}, {"GET", "", "/text"}, // static repeat (memo hit)
		{"GET", "", "/users/42"}, {"GET", "", "/users/7"}, // param, fresh values
		{"GET", "", "/users/new"},       // static precedence over param memo
		{"GET", "", "/users/42"},        // back to param
		{"GET", "", "/users/only-post"}, // 405 shadow, never param
		{"POST", "", "/users/only-post"}, {"POST", "", "/users/only-post"},
		{"GET", "", "/users/only-post"}, // 405 again after POST memo
		{"HEAD", "", "/text"}, {"HEAD", "", "/users/9"}, {"HEAD", "", "/users/10"},
		{"GET", "", "/users/42/posts/hello"}, {"GET", "", "/users/43/posts/world"},
		{"GET", "", "/users/42/posts"},                       // shape mismatch
		{"GET", "", "/files/a/b/c"}, {"GET", "", "/files/x"}, // wildcard
		{"GET", "", "/opt"}, {"GET", "", "/opt/5"}, {"GET", "", "/opt"}, // optional
		{"GET", "", "/nope"}, {"GET", "", "/text"}, // 404 then memo still valid
		{"GET", "", "/text/"}, {"GET", "", "/users/42/"}, // trailing slash (non-strict)
		{"DELETE", "", "/text"}, // 405 on static
		{"GET", "example.com", "/text"}, {"GET", "other.com", "/users/3"},
		{"GET", "", "/"}, {"GET", "", "/"},
	}
	var want []dispatchOutcome
	for _, cfg := range []struct {
		name        string
		memo, cache bool
	}{
		{"memo+cache", true, true},
		{"memo-off", false, true},
		{"cache-off", true, false},
		{"both-off", false, false},
	} {
		app, out := buildMemoApp(cfg.memo, cfg.cache)
		got := runDispatchSeq(app, out, seq)
		if want == nil {
			want = got
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s step %d %v: got %+v want %+v", cfg.name, i, seq[i], got[i], want[i])
			}
		}
	}
	// Spot-check the reference outcomes themselves.
	checks := map[int]dispatchOutcome{
		3:  {pattern: "/users/:id", params: "id=7", status: 200, body: "/users/:id"},
		4:  {pattern: "/users/new", status: 200, body: "/users/new"},
		6:  {status: 405},
		11: {pattern: "/users/:id", params: "id=9", status: 200, body: "/users/:id"},
	}
	for i, w := range checks {
		g := want[i]
		if g.pattern != w.pattern || g.params != w.params || g.status != w.status {
			t.Errorf("step %d %v: got %+v want pattern=%q params=%q status=%d", i, seq[i], g, w.pattern, w.params, w.status)
		}
	}
	if want[6].allow == "" {
		t.Errorf("405 step missing Allow header: %+v", want[6])
	}
}

func TestDispatchMemoHostRouting(t *testing.T) {
	for _, memo := range []bool{true, false} {
		app := New(Config{Cells: -1})
		app.SetRouteMemoEnabled(memo)
		app.Get("/text", func(c Ctx) error { return c.SendString("any") })
		app.Host("api.example.com").Get("/text", func(c Ctx) error { return c.SendString("api") })
		app.Host("api.example.com").Get("/u/:id", func(c Ctx) error { return c.SendString("api-u:" + c.Params("id")) })
		app.Get("/u/:id", func(c Ctx) error { return c.SendString("any-u:" + c.Params("id")) })
		seq := [][3]string{
			{"GET", "api.example.com", "/text"}, {"GET", "api.example.com", "/text"},
			{"GET", "www.example.com", "/text"}, {"GET", "api.example.com:8080", "/text"},
			{"GET", "api.example.com", "/u/1"}, {"GET", "www.example.com", "/u/2"},
			{"GET", "api.example.com", "/u/3"},
		}
		want := []string{"api", "api", "any", "api", "api-u:1", "any-u:2", "api-u:3"}
		c := newCtx(app)
		for i, tc := range seq {
			*c = ctx{app: app, headers: map[string][]string{}, respHeader: map[string][]string{},
				status: 200, stateMu: c.stateMu,
				memoRouter: c.memoRouter, memoRoute: c.memoRoute, memoTmpl: c.memoTmpl,
				memoGen: c.memoGen, memoMethod: c.memoMethod, memoPath: c.memoPath}
			c.method, c.host, c.path = tc[0], tc[1], tc[2]
			app.dispatch(c)
			if c.bodyStr != want[i] {
				t.Errorf("memo=%v step %d %v: body %q want %q", memo, i, tc, c.bodyStr, want[i])
			}
		}
	}
}

func TestDispatchMemoInvalidationOnRegister(t *testing.T) {
	app := New(Config{Cells: -1})
	app.Get("/users/:id", func(c Ctx) error { return c.SendString("param:" + c.Params("id")) })
	app.Get("/text", func(c Ctx) error { return c.SendString("v1") })
	c := newCtx(app)
	dispatch := func(method, path string) string {
		*c = ctx{app: app, headers: map[string][]string{}, respHeader: map[string][]string{},
			status: 200, stateMu: c.stateMu,
			memoRouter: c.memoRouter, memoRoute: c.memoRoute, memoTmpl: c.memoTmpl,
			memoGen: c.memoGen, memoMethod: c.memoMethod, memoPath: c.memoPath}
		c.method, c.path = method, path
		app.dispatch(c)
		return c.bodyStr
	}
	if got := dispatch("GET", "/users/42"); got != "param:42" {
		t.Fatalf("warm param: %q", got)
	}
	if got := dispatch("GET", "/users/42"); got != "param:42" { // memo hit
		t.Fatalf("memo param: %q", got)
	}
	// Registering a static shadow must invalidate the param memo.
	app.Get("/users/42", func(c Ctx) error { return c.SendString("static42") })
	if got := dispatch("GET", "/users/42"); got != "static42" {
		t.Fatalf("after static register: %q, want static42", got)
	}
	if got := dispatch("GET", "/users/43"); got != "param:43" {
		t.Fatalf("param still works: %q", got)
	}
	// Re-registering a static route replaces the handler; memo must not
	// serve the old route.
	if got := dispatch("GET", "/text"); got != "v1" {
		t.Fatalf("warm static: %q", got)
	}
	if got := dispatch("GET", "/text"); got != "v1" {
		t.Fatalf("memo static: %q", got)
	}
	app.Get("/text", func(c Ctx) error { return c.SendString("v2") })
	if got := dispatch("GET", "/text"); got != "v2" {
		t.Fatalf("after re-register: %q, want v2", got)
	}
}

func TestDispatchMemoCrossAppAndBufferAliasing(t *testing.T) {
	app1 := New(Config{Cells: -1})
	app1.Get("/aaaa", func(c Ctx) error { return c.SendString("app1-aaaa") })
	app2 := New(Config{Cells: -1})
	app2.Get("/bbbb", func(c Ctx) error { return c.SendString("app2-bbbb") })
	app2.Get("/aaaa", func(c Ctx) error { return c.SendString("app2-aaaa") })

	c := newCtx(app1)
	// Path backed by a mutable buffer, as in the reactor (unsafe view).
	buf := []byte("/aaaa")
	c.method, c.path = "GET", unsafeStr(buf)
	app1.dispatch(c)
	if c.bodyStr != "app1-aaaa" || c.memoRoute == nil {
		t.Fatalf("warm: body=%q memo=%v", c.bodyStr, c.memoRoute)
	}
	// Buffer reused for a different same-length path: the cloned memo
	// path must not alias the new bytes.
	copy(buf, "/bbbb")
	c2 := newCtx(app1)
	c2.memoRouter, c2.memoRoute, c2.memoTmpl = c.memoRouter, c.memoRoute, c.memoTmpl
	c2.memoGen, c2.memoMethod, c2.memoPath = c.memoGen, c.memoMethod, c.memoPath
	c2.method, c2.path = "GET", unsafeStr(buf)
	app1.dispatch(c2)
	if c2.status != 404 {
		t.Fatalf("aliased buffer: status=%d body=%q, want 404", c2.status, c2.bodyStr)
	}
	// Same memo carried into another App's ctx must never hit there,
	// even if generations happen to coincide.
	c3 := newCtx(app2)
	c3.memoRouter, c3.memoRoute, c3.memoTmpl = c.memoRouter, c.memoRoute, c.memoTmpl
	c3.memoGen, c3.memoMethod, c3.memoPath = c.memoGen, c.memoMethod, c.memoPath
	c3.method, c3.path = "GET", "/aaaa"
	app2.dispatch(c3)
	if c3.bodyStr != "app2-aaaa" {
		t.Fatalf("cross-app memo: body=%q, want app2-aaaa", c3.bodyStr)
	}
	// Long static paths are not memoised (bounded memory).
	long := "/" + strings.Repeat("x", 300)
	app1.Get(long, func(c Ctx) error { return c.SendString("long") })
	c4 := newCtx(app1)
	c4.method, c4.path = "GET", long
	app1.dispatch(c4)
	if c4.bodyStr != "long" || c4.memoRoute != nil {
		t.Fatalf("long path: body=%q memoRoute=%v, want long/nil", c4.bodyStr, c4.memoRoute)
	}
}

func TestDispatchMemoConcurrentRegister(t *testing.T) {
	app := New(Config{Cells: -1})
	app.Get("/text", func(c Ctx) error { return c.SendString("text") })
	app.Get("/users/:id", func(c Ctx) error { return c.SendString("u:" + c.Params("id")) })
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				c := getCtx(app)
				c.method = "GET"
				if (i+g)%2 == 0 {
					c.path = "/text"
				} else {
					c.path = fmt.Sprintf("/users/%d", i)
				}
				app.dispatch(c)
				if c.status != 200 {
					t.Errorf("status %d for %s", c.status, c.path)
				}
				putCtx(c)
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			app.Get(fmt.Sprintf("/dyn%d/:id", i), func(c Ctx) error { return c.SendString("dyn") })
		}
	}()
	wg.Wait()
}

// ---- benchmarks: memo on/off A/B in one binary ----

func benchDispatch(b *testing.B, memo bool, path string) {
	app := New(Config{Cells: -1})
	app.SetRouteMemoEnabled(memo)
	app.Get("/text", func(c Ctx) error { return c.SendString("hello") })
	app.Get("/users/:id", func(c Ctx) error {
		return c.JSONBuilder().Str("id", c.Params("id")).Send()
	})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := getCtx(app)
		c.method = "GET"
		c.path = path
		app.dispatch(c)
		putCtx(c)
	}
}

func BenchmarkDispatchMemo(b *testing.B) {
	b.Run("static-text-memo-on", func(b *testing.B) { benchDispatch(b, true, "/text") })
	b.Run("static-text-memo-off", func(b *testing.B) { benchDispatch(b, false, "/text") })
	b.Run("param-memo-on", func(b *testing.B) { benchDispatch(b, true, "/users/42") })
	b.Run("param-memo-off", func(b *testing.B) { benchDispatch(b, false, "/users/42") })
}

func BenchmarkRouterMatchManyBuckets(b *testing.B) {
	app := New(Config{Cells: -1})
	for i := 0; i < 64; i++ {
		app.Get(fmt.Sprintf("/seg%d/:id", i), cacheTestHandler)
	}
	var buf [8]param
	app.router.match("GET", "", "/seg63/42", buf[:0]) // warm last bucket
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rt, _, _ := app.router.match("GET", "", "/seg63/42", buf[:0])
		benchSink = rt
	}
}

func BenchmarkRouterMatchManyStatic(b *testing.B) {
	app := New(Config{Cells: -1})
	for i := 0; i < 200; i++ {
		app.Get(fmt.Sprintf("/static%d", i), cacheTestHandler)
	}
	var buf [8]param
	app.router.match("GET", "", "/static199", buf[:0])
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rt, _, _ := app.router.match("GET", "", "/static199", buf[:0])
		benchSink = rt
	}
}

func BenchmarkGetPutCtx(b *testing.B) {
	app := New(Config{Cells: -1})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := getCtx(app)
		c.method, c.path, c.bodyStr = "GET", "/text", "hello"
		putCtx(c)
	}
}

func BenchmarkWriteResponseText(b *testing.B) {
	app := New(Config{Cells: -1})
	app.Get("/text", func(c Ctx) error { return c.SendString("hello") })
	var sink bytes.Buffer
	bw := bufio.NewWriter(&sink)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := getCtx(app)
		c.method, c.path = "GET", "/text"
		app.dispatch(c)
		sink.Reset()
		bw.Reset(&sink)
		_ = app.writeResponse(bw, c, true)
		_ = bw.Flush()
		putCtx(c)
	}
}

// TestPutCtxResetsAllFields guards the targeted reset in putCtx: every
// ctx field is filled with a non-zero value via reflection, and after
// putCtx+getCtx each field must be back to its fresh value except the
// documented retained ones. Adding a ctx field without resetting it in
// putCtx fails this test.
func TestPutCtxResetsAllFields(t *testing.T) {
	app := New(Config{Cells: -1})
	c := newCtx(app)
	kept := map[string]bool{
		"headers": true, "respHeader": true, "stateMu": true,
		"jsonBuf": true, "jsonBuilder": true, "capBox": true, // retained, contents cleared
		"memoRouter": true, "memoRoute": true, "memoTmpl": true,
		"memoGen": true, "memoMethod": true, "memoPath": true,
		"reqCtx": true, "status": true, // reset to Background / 200
	}
	v := reflect.ValueOf(c).Elem()
	typ := v.Type()
	for i := 0; i < v.NumField(); i++ {
		name := typ.Field(i).Name
		if kept[name] {
			continue
		}
		f := reflect.NewAt(typ.Field(i).Type, unsafe.Pointer(v.Field(i).UnsafeAddr())).Elem()
		fillNonZero(f)
	}
	c.headers["x-test"] = []string{"v"}
	c.respHeader["X-Test"] = []string{"v"}
	c.jsonBuf = append(c.jsonBuf, "abc"...)
	c.status = 201
	// Gate fields: when set, putCtx discards the ctx instead of
	// pooling it, so they cannot leak; clear them to exercise pooling.
	c.streaming, c.ws, c.abandoned = false, nil, false
	putCtx(c)
	// putCtx resets before pooling, so c itself must already be clean.
	// Check before any getCtx: getCtx may return this same ctx and
	// legitimately set c.app, which is not a reset leak.
	v2 := reflect.ValueOf(c).Elem()
	for i := 0; i < v2.NumField(); i++ {
		name := typ.Field(i).Name
		if kept[name] {
			continue
		}
		f := reflect.NewAt(typ.Field(i).Type, unsafe.Pointer(v2.Field(i).UnsafeAddr())).Elem()
		if !f.IsZero() {
			t.Errorf("field %s not reset by putCtx: %v", name, f)
		}
	}
	if len(c.headers["x-test"]) != 0 || len(c.respHeader["X-Test"]) != 0 {
		t.Errorf("header values not emptied: %v %v", c.headers, c.respHeader)
	}
	if len(c.jsonBuf) != 0 {
		t.Errorf("jsonBuf not emptied: %q", c.jsonBuf)
	}
	if c.status != 200 || c.reqCtx != context.Background() {
		t.Errorf("status/reqCtx = %d/%v, want 200/Background", c.status, c.reqCtx)
	}
}

func fillNonZero(f reflect.Value) {
	switch f.Kind() {
	case reflect.String:
		f.SetString("x")
	case reflect.Bool:
		f.SetBool(true)
	case reflect.Int, reflect.Int64:
		f.SetInt(7)
	case reflect.Uint64:
		f.SetUint(7)
	case reflect.Slice:
		f.Set(reflect.MakeSlice(f.Type(), 1, 1))
	case reflect.Map:
		f.Set(reflect.MakeMap(f.Type()))
	case reflect.Ptr:
		f.Set(reflect.New(f.Type().Elem()))
	case reflect.Interface:
		if f.Type().NumMethod() == 0 {
			f.Set(reflect.ValueOf("x"))
		} else {
			f.Set(reflect.ValueOf(&stubConn{}))
		}
	case reflect.Func:
		f.Set(reflect.MakeFunc(f.Type(), func([]reflect.Value) []reflect.Value {
			return []reflect.Value{reflect.Zero(f.Type().Out(0))}
		}))
	case reflect.Array:
		for i := 0; i < f.Len(); i++ {
			fillNonZero(f.Index(i))
		}
	case reflect.Struct:
		for i := 0; i < f.NumField(); i++ {
			sf := reflect.NewAt(f.Type().Field(i).Type, unsafe.Pointer(f.Field(i).UnsafeAddr())).Elem()
			fillNonZero(sf)
		}
	}
}

// stubConn implements net.Conn (hence io.Reader/Writer) for fillNonZero.
type stubConn struct{}

func (s *stubConn) Read(b []byte) (int, error)         { return 0, nil }
func (s *stubConn) Write(b []byte) (int, error)        { return len(b), nil }
func (s *stubConn) Close() error                       { return nil }
func (s *stubConn) LocalAddr() net.Addr                { return nil }
func (s *stubConn) RemoteAddr() net.Addr               { return nil }
func (s *stubConn) SetDeadline(t time.Time) error      { return nil }
func (s *stubConn) SetReadDeadline(t time.Time) error  { return nil }
func (s *stubConn) SetWriteDeadline(t time.Time) error { return nil }
