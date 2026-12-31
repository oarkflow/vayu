package vayu

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"sync"
	"testing"
)

func cacheTestHandler(c Ctx) error { return c.SendString("ok") }

// matchResult is a comparable snapshot of one router.match outcome.
type matchResult struct {
	pattern string
	method  string
	params  map[string]string
	allow   []string
}

func doMatch(app *App, method, host, path string) matchResult {
	var buf [8]param
	rt, params, allow := app.router.match(method, host, path, buf[:0])
	res := matchResult{allow: allow}
	if rt != nil {
		res.pattern = rt.Pattern
		res.method = rt.Method
	}
	if len(params) > 0 {
		res.params = map[string]string{}
		for _, p := range params {
			res.params[p.key] = p.val
		}
	}
	return res
}

func disableCache(app *App) {
	off := false
	app.router.setCacheConfig(RouteCacheConfig{Enabled: &off})
}

func TestRouteCacheHitMissAndParams(t *testing.T) {
	app := New()
	app.Get("/users/:id<int>/posts/:slug", cacheTestHandler)
	if got := app.router.cacheEntryCount(); got != 0 {
		t.Fatalf("entries before first match = %d, want 0", got)
	}
	// Miss -> store, then hits with fresh param values (no leakage).
	for _, tc := range []struct{ path, id, slug string }{
		{"/users/42/posts/hello-world", "42", "hello-world"},
		{"/users/7/posts/other", "7", "other"},
		{"/users/42/posts/hello-world", "42", "hello-world"},
	} {
		res := doMatch(app, "GET", "", tc.path)
		if res.pattern != "/users/:id<int>/posts/:slug" ||
			res.params["id"] != tc.id || res.params["slug"] != tc.slug {
			t.Fatalf("%s: %+v", tc.path, res)
		}
	}
	if got := app.router.cacheEntryCount(); got != 1 {
		t.Fatalf("entries after warm = %d, want 1", got)
	}
	// Constraint still enforced on the hit path; shape mismatches miss.
	if res := doMatch(app, "GET", "", "/users/abc/posts/x"); res.pattern != "" {
		t.Fatalf("constraint violation matched %+v", res)
	}
	if res := doMatch(app, "GET", "", "/users/42/posts"); res.pattern != "" {
		t.Fatalf("short path matched %+v", res)
	}
	if res := doMatch(app, "GET", "", "/users/42/posts/a/b"); res.pattern != "" {
		t.Fatalf("long path matched %+v", res)
	}
	if res := doMatch(app, "GET", "", "/users//posts/x"); res.pattern != "" {
		t.Fatalf("empty segment matched %+v", res)
	}
	// nil paramBuf (routeFor path) also hits.
	if rt := app.routeFor("GET", "", "/users/9/posts/z"); rt == nil {
		t.Fatal("routeFor with nil paramBuf missed")
	}
}

func TestRouteCacheStaticPrecedence(t *testing.T) {
	for _, staticFirst := range []bool{true, false} {
		app := New()
		if staticFirst {
			app.Get("/users/new", cacheTestHandler)
		}
		app.Get("/users/:id", cacheTestHandler)
		if !staticFirst {
			app.Get("/users/new", cacheTestHandler)
		}
		doMatch(app, "GET", "", "/users/42") // warm param template
		if res := doMatch(app, "GET", "", "/users/new"); res.pattern != "/users/new" {
			t.Fatalf("staticFirst=%v: /users/new -> %+v, want static", staticFirst, res)
		}
		if res := doMatch(app, "GET", "", "/users/42"); res.params["id"] != "42" {
			t.Fatalf("staticFirst=%v: /users/42 -> %+v", staticFirst, res)
		}
	}
}

func TestRouteCacheStatic405Shadow(t *testing.T) {
	app := New()
	app.Post("/users/new", cacheTestHandler)
	app.Get("/users/:id", cacheTestHandler)
	doMatch(app, "GET", "", "/users/42") // warm
	// Trie semantics: static node "new" has routes (POST), so GET is a
	// 405, never the param route. The cache must bail, not hit.
	res := doMatch(app, "GET", "", "/users/new")
	if res.pattern != "" || !reflect.DeepEqual(res.allow, []string{"OPTIONS", "POST"}) {
		t.Fatalf("GET /users/new = %+v, want 405 POST", res)
	}
}

func TestRouteCacheInvalidationOnRegister(t *testing.T) {
	app := New()
	app.Get("/users/:id", cacheTestHandler)
	doMatch(app, "GET", "", "/users/42")
	doMatch(app, "GET", "", "/users/new")
	if got := app.router.cacheEntryCount(); got != 1 {
		t.Fatalf("entries = %d, want 1", got)
	}
	// A new static sibling must win immediately.
	app.Get("/users/new", cacheTestHandler)
	if res := doMatch(app, "GET", "", "/users/new"); res.pattern != "/users/new" {
		t.Fatalf("after static register: %+v", res)
	}
	// A static route for a previously cached param value must win.
	app.Get("/users/42", cacheTestHandler)
	if res := doMatch(app, "GET", "", "/users/42"); res.pattern != "/users/42" {
		t.Fatalf("after exact static register: %+v", res)
	}
	// A wildcard sibling must not steal param matches, and must catch
	// deeper paths.
	app.Get("/users/*rest", cacheTestHandler)
	if res := doMatch(app, "GET", "", "/users/7"); res.pattern != "/users/:id" || res.params["id"] != "7" {
		t.Fatalf("param after wildcard register: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/users/a/b"); res.pattern != "/users/*rest" || res.params["rest"] != "a/b" {
		t.Fatalf("wildcard after register: %+v", res)
	}
	// A competing param route sharing the node: first name still wins.
	app.Get("/users/:name/profile", cacheTestHandler)
	if res := doMatch(app, "GET", "", "/users/7/profile"); res.params["id"] != "7" {
		t.Fatalf("shared param node: %+v", res)
	}
}

func TestRouteCacheDeeperStaticVsParam(t *testing.T) {
	for _, staticFirst := range []bool{true, false} {
		app := New()
		if staticFirst {
			app.Get("/users/:id/settings", cacheTestHandler)
		}
		app.Get("/users/:id/:tab", cacheTestHandler)
		if !staticFirst {
			app.Get("/users/:id/settings", cacheTestHandler)
		}
		// Warm both templates.
		doMatch(app, "GET", "", "/users/42/profile")
		doMatch(app, "GET", "", "/users/42/settings")
		if res := doMatch(app, "GET", "", "/users/42/settings"); res.pattern != "/users/:id/settings" {
			t.Fatalf("staticFirst=%v settings: %+v", staticFirst, res)
		}
		if res := doMatch(app, "GET", "", "/users/42/profile"); res.pattern != "/users/:id/:tab" || res.params["tab"] != "profile" {
			t.Fatalf("staticFirst=%v profile: %+v", staticFirst, res)
		}
	}
}

func TestRouteCacheUncacheableShapes(t *testing.T) {
	app := New()
	app.Get("/files/*path", cacheTestHandler)
	app.Get("/opt/:id?", cacheTestHandler)
	app.Get("/a/:x/c", cacheTestHandler)
	app.Get("/a/:y/d", cacheTestHandler) // shares param node; key stays "x"
	app.Get("/b/:x<int>/c", cacheTestHandler)
	app.Get("/b/:y<alpha>/d", cacheTestHandler) // shares node; constraint stays int

	if res := doMatch(app, "GET", "", "/files/a/b.txt"); res.params["path"] != "a/b.txt" {
		t.Fatalf("wildcard: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/opt"); res.pattern != "/opt/:id?" || res.params["id"] != "" {
		t.Fatalf("optional empty: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/opt/5"); res.params["id"] != "5" {
		t.Fatalf("optional value: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/a/1/d"); res.pattern != "/a/:y/d" || res.params["x"] != "1" {
		t.Fatalf("shared param name: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/b/abc/d"); res.pattern != "" {
		t.Fatalf("shared constraint should reject alpha: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/b/12/d"); res.pattern != "/b/:y<alpha>/d" || res.params["x"] != "12" {
		t.Fatalf("shared constraint int value: %+v", res)
	}
	// Only /a/:x/c and /b/:x<int>/c are cacheable shapes; warm them and
	// confirm the uncacheable ones added nothing.
	doMatch(app, "GET", "", "/a/1/c")
	doMatch(app, "GET", "", "/b/12/c")
	doMatch(app, "GET", "", "/files/x")
	doMatch(app, "GET", "", "/opt/9")
	doMatch(app, "GET", "", "/a/2/d")
	if got := app.router.cacheEntryCount(); got != 2 {
		t.Fatalf("entries = %d, want 2 (only unambiguous param shapes)", got)
	}
	// Repeat the uncacheable matches: still correct via the trie.
	if res := doMatch(app, "GET", "", "/a/2/d"); res.params["x"] != "2" {
		t.Fatalf("shared param repeat: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/opt"); res.pattern != "/opt/:id?" {
		t.Fatalf("optional repeat: %+v", res)
	}
}

func TestRouteCache404405AndHead(t *testing.T) {
	app := New()
	app.Get("/users/:id", cacheTestHandler)
	doMatch(app, "GET", "", "/users/42") // warm
	if res := doMatch(app, "POST", "", "/users/42"); res.pattern != "" ||
		!reflect.DeepEqual(res.allow, []string{"GET", "HEAD", "OPTIONS"}) {
		t.Fatalf("405: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/nope/42"); res.pattern != "" || len(res.allow) != 0 {
		t.Fatalf("404: %+v", res)
	}
	// HEAD falls back to the GET route, params included, and caches
	// under HEAD; registering a real HEAD route invalidates it.
	if res := doMatch(app, "HEAD", "", "/users/42"); res.method != "GET" || res.params["id"] != "42" {
		t.Fatalf("HEAD fallback: %+v", res)
	}
	if res := doMatch(app, "HEAD", "", "/users/43"); res.method != "GET" || res.params["id"] != "43" {
		t.Fatalf("HEAD fallback hit: %+v", res)
	}
	app.Head("/users/:id", cacheTestHandler)
	if res := doMatch(app, "HEAD", "", "/users/42"); res.method != "HEAD" {
		t.Fatalf("HEAD after register: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/users/42"); res.method != "GET" {
		t.Fatalf("GET after HEAD register: %+v", res)
	}
}

func TestRouteCacheHostRoutesNotCached(t *testing.T) {
	app := New()
	app.Host("api.example.com").Get("/users/:id", cacheTestHandler)
	app.Host("*.example.com").Get("/wild/:id", cacheTestHandler)
	app.Get("/users/:id", cacheTestHandler)
	// Any-host route pattern is identical; distinguish by route pointer
	// host via a second app shape: use distinct patterns instead.
	app2 := New()
	app2.Host("api.example.com").Get("/h/:id", cacheTestHandler)
	app2.Get("/h/:name", cacheTestHandler)
	for i := 0; i < 2; i++ { // second round would be cache hits if cached
		if res := doMatch(app2, "GET", "api.example.com", "/h/1"); res.pattern != "/h/:id" {
			t.Fatalf("exact host: %+v", res)
		}
		if res := doMatch(app2, "GET", "other.test", "/h/1"); res.pattern != "/h/:name" {
			t.Fatalf("any host: %+v", res)
		}
		if res := doMatch(app, "GET", "api.example.com:8080", "/users/1"); res.pattern != "/users/:id" {
			t.Fatalf("host with port: %+v", res)
		}
		if res := doMatch(app, "GET", "x.example.com", "/wild/2"); res.pattern != "/wild/:id" || res.params["id"] != "2" {
			t.Fatalf("wildcard host: %+v", res)
		}
	}
	if got := app.router.cacheEntryCount(); got != 0 {
		t.Fatalf("host app entries = %d, want 0", got)
	}
	if got := app2.router.cacheEntryCount(); got != 0 {
		t.Fatalf("host app2 entries = %d, want 0", got)
	}
}

func TestRouteCacheTrailingSlash(t *testing.T) {
	app := New()
	app.Get("/users/:id", cacheTestHandler)
	doMatch(app, "GET", "", "/users/42")
	if res := doMatch(app, "GET", "", "/users/43/"); res.params["id"] != "43" {
		t.Fatalf("non-strict trailing slash: %+v", res)
	}
	strict := New(Config{StrictRouting: true})
	strict.Get("/users/:id", cacheTestHandler)
	strictOff := New(Config{StrictRouting: true})
	disableCache(strictOff)
	strictOff.Get("/users/:id", cacheTestHandler)
	doMatch(strict, "GET", "", "/users/42")
	for _, p := range []string{"/users/42", "/users/42/", "/users/42//"} {
		got := doMatch(strict, "GET", "", p)
		want := doMatch(strictOff, "GET", "", p)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("strict %s: got %+v want %+v", p, got, want)
		}
	}
}

func TestRouteCacheParamFirst(t *testing.T) {
	app := New()
	app.Get("/users/:id", cacheTestHandler)
	app.Get("/:tenant/dashboard", cacheTestHandler)
	doMatch(app, "GET", "", "/acme/dashboard") // warm param-first
	doMatch(app, "GET", "", "/users/42")       // warm static-first
	if res := doMatch(app, "GET", "", "/acme/dashboard"); res.pattern != "/:tenant/dashboard" || res.params["tenant"] != "acme" {
		t.Fatalf("param-first: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/users/42"); res.pattern != "/users/:id" || res.params["id"] != "42" {
		t.Fatalf("static-first: %+v", res)
	}
	// Static branch wins over param-first when both could match.
	if res := doMatch(app, "GET", "", "/users/dashboard"); res.pattern != "/users/:id" || res.params["id"] != "dashboard" {
		t.Fatalf("precedence: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/acme/other"); res.pattern != "" {
		t.Fatalf("param-first miss: %+v", res)
	}
}

func TestRouteCacheCapacityAndDisable(t *testing.T) {
	app := New()
	app.router.setCacheConfig(RouteCacheConfig{Capacity: 4})
	for i := 0; i < 6; i++ {
		app.Get(fmt.Sprintf("/r%d/:id", i), cacheTestHandler)
	}
	for i := 0; i < 6; i++ {
		res := doMatch(app, "GET", "", fmt.Sprintf("/r%d/x", i))
		if res.params["id"] != "x" {
			t.Fatalf("capacity route %d: %+v", i, res)
		}
		if got := app.router.cacheEntryCount(); got > 4 {
			t.Fatalf("entries = %d exceeds capacity 4", got)
		}
	}
	// Disabled: no entries, still correct.
	disableCache(app)
	if res := doMatch(app, "GET", "", "/r0/y"); res.params["id"] != "y" {
		t.Fatalf("disabled match: %+v", res)
	}
	if got := app.router.cacheEntryCount(); got != 0 {
		t.Fatalf("disabled entries = %d, want 0", got)
	}
	// Negative capacity also disables; zero restores defaults.
	app.router.setCacheConfig(RouteCacheConfig{Capacity: -1})
	doMatch(app, "GET", "", "/r0/y")
	if got := app.router.cacheEntryCount(); got != 0 {
		t.Fatalf("negative capacity entries = %d, want 0", got)
	}
	app.router.setCacheConfig(RouteCacheConfig{})
	doMatch(app, "GET", "", "/r0/y")
	if got := app.router.cacheEntryCount(); got != 1 {
		t.Fatalf("re-enabled entries = %d, want 1", got)
	}
}

func TestRouteCacheWideFanout(t *testing.T) {
	app := New()
	// > smallFanout static siblings: node promotes to a map; the param
	// template still caches and static values still bail correctly.
	for i := 0; i < 12; i++ {
		app.Get(fmt.Sprintf("/w/s%d", i), cacheTestHandler)
	}
	app.Get("/w/:id", cacheTestHandler)
	doMatch(app, "GET", "", "/w/42")
	if got := app.router.cacheEntryCount(); got != 1 {
		t.Fatalf("entries = %d, want 1", got)
	}
	for i := 0; i < 12; i++ {
		p := fmt.Sprintf("/w/s%d", i)
		if res := doMatch(app, "GET", "", p); res.pattern != p {
			t.Fatalf("promoted static %s: %+v", p, res)
		}
	}
	if res := doMatch(app, "GET", "", "/w/42"); res.params["id"] != "42" {
		t.Fatalf("param after promotion: %+v", res)
	}

	// > maxTemplateSiblings siblings: not cached, still correct.
	app2 := New()
	for i := 0; i < maxTemplateSiblings+5; i++ {
		app2.Get(fmt.Sprintf("/w/s%d", i), cacheTestHandler)
	}
	app2.Get("/w/:id", cacheTestHandler)
	if res := doMatch(app2, "GET", "", "/w/42"); res.params["id"] != "42" {
		t.Fatalf("wide fanout param: %+v", res)
	}
	if got := app2.router.cacheEntryCount(); got != 0 {
		t.Fatalf("wide fanout entries = %d, want 0", got)
	}
	if res := doMatch(app2, "GET", "", "/w/s3"); res.pattern != "/w/s3" {
		t.Fatalf("wide fanout static: %+v", res)
	}
}

// TestRouteCacheDifferential compares cache-enabled vs cache-disabled
// outcomes over a route set exercising every shape and a path set
// exercising the odd corners. Two rounds: the second runs on warm
// templates.
func TestRouteCacheDifferential(t *testing.T) {
	build := func(disable bool) *App {
		app := New()
		if disable {
			disableCache(app)
		}
		app.Get("/users/:id<int>", cacheTestHandler)
		app.Put("/users/:id<int>", cacheTestHandler)
		app.Get("/users/new", cacheTestHandler)
		app.Post("/users/new", cacheTestHandler)
		app.Get("/users/:id<int>/posts/:slug", cacheTestHandler)
		app.Get("/files/*path", cacheTestHandler)
		app.Get("/opt/:id?", cacheTestHandler)
		app.Get("/:tenant/dashboard", cacheTestHandler)
		app.Get("/a/:x/c", cacheTestHandler)
		app.Get("/a/:y/d", cacheTestHandler)
		app.Get("/static/page", cacheTestHandler)
		app.Get("/", cacheTestHandler)
		return app
	}
	on, off := build(false), build(true)
	paths := []string{
		"/", "", "/users/42", "/users/new", "/users/abc", "/users/-1",
		"/users/42/posts/hello", "/users/42/posts", "/users/42/",
		"//users/42", "/users//42", "/users/42//", "users/42",
		"/files/a/b.txt", "/files", "/files/", "/opt", "/opt/5", "/opt/",
		"/acme/dashboard", "/users/dashboard", "/acme/other",
		"/a/1/c", "/a/1/d", "/a/1/e", "/static/page", "/static/page/",
		"/STATIC/page", "/users/42/posts/a/b", "/nope", "/users",
	}
	methods := []string{"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS"}
	for round := 0; round < 2; round++ {
		for _, m := range methods {
			for _, p := range paths {
				got := doMatch(on, m, "", p)
				want := doMatch(off, m, "", p)
				sort.Strings(got.allow)
				sort.Strings(want.allow)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("round %d %s %q: cache %+v, trie %+v", round, m, p, got, want)
				}
			}
		}
	}
	if got := on.router.cacheEntryCount(); got == 0 {
		t.Fatal("differential run cached nothing; test is not exercising hits")
	}
}

func TestRouteCacheConcurrentDispatchRegister(t *testing.T) {
	app := New()
	app.Get("/users/:id", cacheTestHandler)
	app.Get("/users/new", cacheTestHandler)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf [8]param
			for i := 0; i < 500; i++ {
				rt, params, _ := app.router.match("GET", "", "/users/42", buf[:0])
				if rt == nil || len(params) != 1 || params[0].val != "42" {
					t.Errorf("concurrent match: rt=%v params=%v", rt, params)
					return
				}
				app.router.match("GET", "", "/users/new", buf[:0])
				app.router.match("POST", "", "/users/42", buf[:0])
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			app.Get(fmt.Sprintf("/dyn%d/:id", i), cacheTestHandler)
			app.Get(fmt.Sprintf("/dyn%d/static", i), cacheTestHandler)
		}
	}()
	wg.Wait()
	if res := doMatch(app, "GET", "", "/dyn49/7"); res.params["id"] != "7" {
		t.Fatalf("post-register match: %+v", res)
	}
	if res := doMatch(app, "GET", "", "/users/42"); res.params["id"] != "42" {
		t.Fatalf("post-register param: %+v", res)
	}
}

var benchSink *Route

func BenchmarkRouterMatchParamCacheHit(b *testing.B) {
	app := New()
	app.Get("/users/:id<int>/posts/:slug", cacheTestHandler)
	var buf [8]param
	app.router.match("GET", "", "/users/42/posts/hello-world", buf[:0]) // warm
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rt, _, _ := app.router.match("GET", "", "/users/42/posts/hello-world", buf[:0])
		benchSink = rt
	}
}

func BenchmarkRouterMatchParamCacheDisabled(b *testing.B) {
	app := New()
	disableCache(app)
	app.Get("/users/:id<int>/posts/:slug", cacheTestHandler)
	var buf [8]param
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rt, _, _ := app.router.match("GET", "", "/users/42/posts/hello-world", buf[:0])
		benchSink = rt
	}
}

func BenchmarkRouterMatchStatic(b *testing.B) {
	app := New()
	app.Get("/users/list", cacheTestHandler)
	app.Get("/users/:id<int>", cacheTestHandler)
	var buf [8]param
	app.router.match("GET", "", "/users/list", buf[:0]) // publish snapshot
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rt, _, _ := app.router.match("GET", "", "/users/list", buf[:0])
		benchSink = rt
	}
}

func TestConstraintIntUintEquivalence(t *testing.T) {
	vals := []string{"", "+", "-", "0", "42", "+42", "-42", "0042", "4a", "a4",
		" 42", "42 ", "4_2", "9223372036854775807", "9223372036854775808",
		"-9223372036854775808", "-9223372036854775809", "18446744073709551615",
		"18446744073709551616", "99999999999999999999999999", "+0", "-0"}
	for _, v := range vals {
		_, err := strconv.ParseInt(v, 10, 64)
		if got := constraintOK("int", nil, v); got != (err == nil) {
			t.Errorf("int %q: got %v, ParseInt err=%v", v, got, err)
		}
		_, uerr := strconv.ParseUint(v, 10, 64)
		wantUint := uerr == nil && v != "" && v[0] >= '0' && v[0] <= '9'
		if got := constraintOK("uint", nil, v); got != wantUint {
			t.Errorf("uint %q: got %v, want %v", v, got, wantUint)
		}
	}
}
