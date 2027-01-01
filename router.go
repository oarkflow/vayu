package vayu

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Route is a registered route.
type Route struct {
	Method    string
	Pattern   string
	Name      string
	Host      string
	handler   Handler
	app       *App // owning app (set by addRoute; .Streaming()/.Blocking() flags)
	skipAuth  bool
	streaming bool
	blocking  bool
	requires  []Capability
}

// RouteBuilder builds a route with pipeline middleware.
type RouteBuilder struct {
	app    *App
	method string
	path   string
	host   string
	mw     []Middleware
	name   string
}

// Use adds pipeline middleware to the route being built.
func (b *RouteBuilder) Use(mw ...Middleware) *RouteBuilder {
	b.mw = append(b.mw, mw...)
	return b
}

// Name names the route (reverse URL generation).
func (b *RouteBuilder) Name(n string) *RouteBuilder { b.name = n; return b }

// Then registers the final handler.
func (b *RouteBuilder) Then(h Handler) *Route {
	return b.app.addRoute(b.method, b.host, b.path, b.name, b.mw, h)
}

// Group is a route group with a shared prefix/middleware/host.
type Group struct {
	app    *App
	prefix string
	host   string
	mw     []Middleware
}

// Group creates a route group.
func (a *App) Group(prefix string, mw ...Middleware) *Group {
	return &Group{app: a, prefix: strings.TrimSuffix(prefix, "/"), mw: mw}
}

// Host creates a host-scoped group (supports "*.example.com").
func (a *App) Host(host string, mw ...Middleware) *Group {
	return &Group{app: a, host: host, mw: mw}
}

// Use adds middleware to the group.
func (g *Group) Use(mw ...Middleware) *Group { g.mw = append(g.mw, mw...); return g }

// Group creates a nested group.
func (g *Group) Group(prefix string, mw ...Middleware) *Group {
	return &Group{app: g.app, prefix: g.prefix + strings.TrimSuffix(prefix, "/"),
		host: g.host, mw: append(append([]Middleware{}, g.mw...), mw...)}
}

func joinPath(prefix, path string) string {
	if prefix == "" {
		if path == "" {
			return "/"
		}
		return path
	}
	if path == "" || path == "/" {
		return prefix + "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return prefix + path
}

// ---- trie ----

// smallFanout is the static-child count up to which a trie node keeps
// its children in a slice and looks them up by linear scan. Most nodes
// have a handful of static children, where scanning short segment
// strings beats hashing them into a map; wider nodes promote to a map.
const smallFanout = 8

type staticChild struct {
	seg  string
	node *trieNode
}

type routeEntry struct {
	method string
	route  *Route
}

type trieNode struct {
	kids     []staticChild        // static children while fanout <= smallFanout
	static   map[string]*trieNode // promoted static children (kids dropped)
	param    *trieNode
	paramKey string
	paramOpt bool
	constr   string
	re       *regexp.Regexp
	wild     *trieNode
	wildKey  string
	routes   []routeEntry // method -> route; usually 1-2 entries
}

func (n *trieNode) lookupChild(seg string) *trieNode {
	if n.static != nil {
		return n.static[seg]
	}
	for i := range n.kids {
		if n.kids[i].seg == seg {
			return n.kids[i].node
		}
	}
	return nil
}

func (n *trieNode) child(seg string) *trieNode {
	if c := n.lookupChild(seg); c != nil {
		return c
	}
	c := &trieNode{}
	if n.static != nil {
		n.static[seg] = c
		return c
	}
	n.kids = append(n.kids, staticChild{seg, c})
	if len(n.kids) > smallFanout {
		n.static = make(map[string]*trieNode, len(n.kids))
		for _, k := range n.kids {
			n.static[k.seg] = k.node
		}
		n.kids = nil
	}
	return c
}

// staticSiblingNames returns the names of all static children.
func (n *trieNode) staticSiblingNames() []string {
	if n.static != nil {
		names := make([]string, 0, len(n.static))
		for seg := range n.static {
			names = append(names, seg)
		}
		return names
	}
	if len(n.kids) == 0 {
		return nil
	}
	names := make([]string, len(n.kids))
	for i, k := range n.kids {
		names[i] = k.seg
	}
	return names
}

func (n *trieNode) routeFor(method string) *Route {
	for i := range n.routes {
		if n.routes[i].method == method {
			return n.routes[i].route
		}
	}
	return nil
}

func (n *trieNode) setRoute(method string, rt *Route) {
	for i := range n.routes {
		if n.routes[i].method == method {
			n.routes[i].route = rt
			return
		}
	}
	n.routes = append(n.routes, routeEntry{method, rt})
}

type router struct {
	strict bool
	// mu guards the registration state below (trie, static tables,
	// named, all) against concurrent dispatch. The dispatch hot paths
	// (template cache, static snapshot) are lock-free; only a cache
	// miss takes the read lock to walk the trie.
	mu    sync.RWMutex
	hosts map[string]*trieNode // host pattern -> root ("" = any)
	// Static fast path: nested maps avoid key-concat allocation.
	// These are the builder tables, mutated under mu; dispatch reads
	// the immutable snapshot published from them (see staticLookup).
	staticAny  map[string]map[string]*Route            // method -> path
	staticHost map[string]map[string]map[string]*Route // host -> method -> path
	staticList []*Route
	named      map[string]*Route
	all        []*Route

	// gen bumps on every registration; cached templates and the
	// static snapshot carry the generation they were built under and
	// never serve past it.
	gen atomic.Uint64
	// hostRouting mirrors len(staticHost) > 0 || len(hosts) > 1 for
	// the lock-free dispatch path.
	hostRouting atomic.Bool
	staticSnap  atomic.Pointer[staticSnapshot]

	// Param route cache (router_cache.go).
	cacheSnap       atomic.Pointer[routeCacheSnapshot]
	cacheMu         sync.Mutex
	cacheEnabled    atomic.Bool
	cacheCapacity   atomic.Int64
	cacheParamFirst atomic.Bool
	// memoEnabled gates the ctx-local last-route memo (router_cache.go).
	memoEnabled atomic.Bool
}

type staticEntry struct {
	method, path string
	route        *Route
}

// maxStaticFlat bounds the linear-scan static table; larger tables use
// the nested maps (hashing wins once the scan gets long).
const maxStaticFlat = 32

type staticSnapshot struct {
	gen  uint64
	any  map[string]map[string]*Route
	host map[string]map[string]map[string]*Route
	// flat is the any-host table as a slice when it is small enough
	// that scanning beats two map hashes; nil when the maps are used.
	flat []staticEntry
}

func newRouter(strict bool) *router {
	r := &router{strict: strict, hosts: map[string]*trieNode{},
		staticAny:  map[string]map[string]*Route{},
		staticHost: map[string]map[string]map[string]*Route{},
		named:      map[string]*Route{}}
	r.cacheEnabled.Store(true)
	r.cacheCapacity.Store(defaultRouteCacheCapacity)
	r.memoEnabled.Store(true)
	return r
}

// staticLookup is the lock-free static fast path. fresh is false when
// the snapshot predates the latest registration; the caller then takes
// the slow path, which rebuilds the snapshot.
func (r *router) staticLookup(method, host, path string) (rt *Route, fresh bool) {
	snap := r.staticSnap.Load()
	if snap == nil || snap.gen != r.gen.Load() {
		return nil, false
	}
	if host != "" {
		if byMethod := snap.host[host]; byMethod != nil {
			if rt := byMethod[method][path]; rt != nil {
				return rt, true
			}
		}
	}
	if snap.flat != nil {
		for i := range snap.flat {
			if snap.flat[i].method == method && snap.flat[i].path == path {
				return snap.flat[i].route, true
			}
		}
		return nil, true
	}
	return snap.any[method][path], true
}

// staticLookupLocked reads the builder tables; caller holds mu.
func (r *router) staticLookupLocked(method, host, path string) *Route {
	if host != "" {
		if byMethod := r.staticHost[host]; byMethod != nil {
			if rt := byMethod[method][path]; rt != nil {
				return rt
			}
		}
	}
	return r.staticAny[method][path]
}

// publishStaticSnapshot clones the builder tables into an immutable
// snapshot for lock-free dispatch. Caller holds mu (read or write);
// rebuilding only happens on the first dispatch after a registration
// burst, never per request.
func (r *router) publishStaticSnapshot() {
	snap := &staticSnapshot{
		gen:  r.gen.Load(),
		any:  make(map[string]map[string]*Route, len(r.staticAny)),
		host: make(map[string]map[string]map[string]*Route, len(r.staticHost)),
	}
	flatCount := 0
	for _, byPath := range r.staticAny {
		flatCount += len(byPath)
	}
	if flatCount <= maxStaticFlat {
		snap.flat = make([]staticEntry, 0, flatCount)
	}
	for method, byPath := range r.staticAny {
		cp := make(map[string]*Route, len(byPath))
		for p, rt := range byPath {
			cp[p] = rt
			if snap.flat != nil {
				snap.flat = append(snap.flat, staticEntry{method, p, rt})
			}
		}
		snap.any[method] = cp
	}
	for host, byMethod := range r.staticHost {
		cp := make(map[string]map[string]*Route, len(byMethod))
		for method, byPath := range byMethod {
			inner := make(map[string]*Route, len(byPath))
			for p, rt := range byPath {
				inner[p] = rt
			}
			cp[method] = inner
		}
		snap.host[host] = cp
	}
	r.staticSnap.Store(snap)
}

func splitPathInto(p string, buf []string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return buf[:0]
	}
	for {
		i := strings.IndexByte(p, '/')
		if i < 0 {
			return append(buf, p)
		}
		buf = append(buf, p[:i])
		p = p[i+1:]
	}
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func (r *router) root(host string) *trieNode {
	root, ok := r.hosts[host]
	if !ok {
		root = &trieNode{}
		r.hosts[host] = root
	}
	return root
}

func parseSegment(seg string) (kind, name, constr string) {
	if strings.HasPrefix(seg, "*") {
		name = strings.TrimPrefix(seg, "*")
		if name == "" {
			name = "wildcard"
		}
		return "wild", name, ""
	}
	if strings.HasPrefix(seg, ":") {
		rest := seg[1:]
		opt := strings.HasSuffix(rest, "?")
		if opt {
			rest = strings.TrimSuffix(rest, "?")
		}
		if i := strings.Index(rest, "<"); i >= 0 && strings.HasSuffix(rest, ">") {
			name := rest[:i]
			if opt {
				name += "?"
			}
			return "param", name, rest[i+1 : len(rest)-1]
		}
		if opt {
			rest += "?"
		}
		return "param", rest, ""
	}
	return "static", seg, ""
}

func (r *router) add(route *Route) {
	r.mu.Lock()
	defer func() {
		// Invalidate cached templates and the static snapshot even if
		// registration panics (bad constraint) after partial mutation.
		r.hostRouting.Store(len(r.staticHost) > 0 || len(r.hosts) > 1)
		r.gen.Add(1)
		r.mu.Unlock()
	}()
	r.all = append(r.all, route)
	if route.Name != "" {
		r.named[route.Name] = route
	}
	// Static fast path: no params/wildcards.
	if !strings.ContainsAny(route.Pattern, ":*") {
		p := normPath(route.Pattern, r.strict)
		r.staticList = append(r.staticList, route)
		if route.Host == "" {
			byPath := r.staticAny[route.Method]
			if byPath == nil {
				byPath = map[string]*Route{}
				r.staticAny[route.Method] = byPath
			}
			byPath[p] = route
		} else {
			byMethod := r.staticHost[route.Host]
			if byMethod == nil {
				byMethod = map[string]map[string]*Route{}
				r.staticHost[route.Host] = byMethod
			}
			byPath := byMethod[route.Method]
			if byPath == nil {
				byPath = map[string]*Route{}
				byMethod[route.Method] = byPath
			}
			byPath[p] = route
		}
	}
	node := r.root(route.Host)
	for _, seg := range splitPath(route.Pattern) {
		kind, name, constr := parseSegment(seg)
		switch kind {
		case "static":
			node = node.child(seg)
		case "param":
			if node.param == nil {
				node.param = &trieNode{}
				node.paramKey = strings.TrimSuffix(name, "?")
				node.paramOpt = strings.HasSuffix(name, "?")
				node.constr = constr
				node.re = compileConstraint(constr)
			}
			node = node.param
		case "wild":
			if node.wild == nil {
				node.wild = &trieNode{}
				node.wildKey = name
			}
			node = node.wild
		}
	}
	node.setRoute(route.Method, route)
}

func normPath(p string, strict bool) string {
	if p == "" {
		return "/"
	}
	if !strict && len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

var knownConstraints = map[string]bool{
	"": true, "int": true, "uint": true, "uuid": true,
	"alpha": true, "slug": true, "alphanum": true, "float": true,
}

// compileConstraint validates at registration; unknown -> panic.
// Bare regex like <[0-9]+> and <regex:...> both supported.
func compileConstraint(constr string) *regexp.Regexp {
	if knownConstraints[constr] {
		return nil
	}
	pat := constr
	if len(pat) > 6 && pat[:6] == "regex:" {
		pat = pat[6:]
	} else if isBareWord(pat) {
		panic("vayu: unknown route constraint <" + constr + ">")
	}
	re, err := regexp.Compile("^(?:" + pat + ")$")
	if err != nil {
		panic("vayu: invalid route constraint <" + constr + ">: " + err.Error())
	}
	return re
}
func isBareWord(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return s != ""
}

// validInt matches strconv.ParseInt(v, 10, 64) acceptance exactly
// (optional sign, digits, int64 range) without the call overhead.
func validInt(v string) bool {
	i := 0
	limit := uint64(1<<63 - 1)
	if i < len(v) && (v[0] == '+' || v[0] == '-') {
		if v[0] == '-' {
			limit = 1 << 63
		}
		i++
	}
	if i == len(v) {
		return false
	}
	var n uint64
	for ; i < len(v); i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return false
		}
		d := uint64(c - '0')
		if n > (limit-d)/10 {
			return false
		}
		n = n*10 + d
	}
	return true
}

// validUint matches the previous digits-only + ParseUint(v, 10, 64)
// acceptance exactly (no sign, uint64 range).
func validUint(v string) bool {
	if v == "" {
		return false
	}
	const limit = ^uint64(0)
	var n uint64
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return false
		}
		d := uint64(c - '0')
		if n > (limit-d)/10 {
			return false
		}
		n = n*10 + d
	}
	return true
}

func constraintOK(constr string, re *regexp.Regexp, v string) bool {
	switch constr {
	case "":
		return v != ""
	case "int":
		return validInt(v)
	case "uint":
		return validUint(v)
	case "uuid":
		if len(v) != 36 {
			return false
		}
		for i := 0; i < 36; i++ {
			c := v[i]
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if c != '-' {
					return false
				}
			} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		return true
	case "alpha":
		for _, ch := range v {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z') {
				return false
			}
		}
		return v != ""
	case "alphanum":
		for _, ch := range v {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9') {
				return false
			}
		}
		return v != ""
	case "float":
		_, err := strconv.ParseFloat(v, 64)
		return err == nil
	case "slug":
		for _, ch := range v {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
		return v != ""
	default:
		if re != nil {
			return re.MatchString(v)
		}
		return false
	}
}

// match finds a route. Returns (route, params, allowMethods).
//
// Lock-free tiers first: the param template cache (host routing
// inactive only; see router_cache.go for why a hit preserves static
// precedence) and the static snapshot. Anything they cannot settle
// takes the read lock and walks the trie in matchSlow, which is also
// where templates are stored. Registration takes the write lock and
// bumps the generation, so concurrent dispatch+registration is
// race-safe; a lock-free hit racing a registration linearises before
// it.
func (r *router) match(method, host, path string, paramBuf []param) (*Route, []param, []string) {
	norm := path
	if !r.strict && len(norm) > 1 && norm[len(norm)-1] == '/' {
		norm = norm[:len(norm)-1]
	}
	if r.hostRouting.Load() {
		h := stripPort(host)
		if rt, fresh := r.staticLookup(method, h, norm); fresh {
			if rt != nil {
				return rt, nil, nil
			}
			if method == "HEAD" {
				if rt, _ := r.staticLookup("GET", h, norm); rt != nil {
					return rt, nil, nil
				}
			}
		}
		return r.matchSlow(method, host, path, paramBuf)
	}
	// No host-scoped routes: host is ignored, as before.
	if rt, params, ok := r.cacheLookup(method, norm, paramBuf); ok {
		return rt, params, nil
	}
	if rt, fresh := r.staticLookup(method, "", norm); fresh {
		if rt != nil {
			return rt, nil, nil
		}
		if method == "HEAD" {
			if rt, _ := r.staticLookup("GET", "", norm); rt != nil {
				return rt, nil, nil
			}
		}
	}
	return r.matchSlow(method, host, path, paramBuf)
}

// matchSlow is the full lookup under the read lock: static table, then
// trie (exact host, wildcard host, any host), then the static 405
// check. It re-derives normalisation from the original host/path so a
// registration that landed after the lock-free tiers is honoured.
func (r *router) matchSlow(method, host, path string, paramBuf []param) (*Route, []param, []string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if snap := r.staticSnap.Load(); snap == nil || snap.gen != r.gen.Load() {
		r.publishStaticSnapshot()
	}
	if !r.strict && len(path) > 1 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}
	hostRouting := len(r.staticHost) > 0 || len(r.hosts) > 1
	if hostRouting {
		host = stripPort(host)
	} else {
		host = ""
	}
	// Tier 0: static fast path (exact host, then any-host).
	if rt := r.staticLookupLocked(method, host, path); rt != nil {
		return rt, nil, nil
	}
	if method == "HEAD" {
		if rt := r.staticLookupLocked("GET", host, path); rt != nil {
			return rt, nil, nil
		}
	}
	// Tier 1: trie (exact host, wildcard host, any host).
	var segBuf [16]string
	segs := splitPathInto(path, segBuf[:0])
	var candBuf [3]string
	cands := candBuf[:0]
	if host != "" {
		cands = append(cands, host)
		if i := strings.Index(host, "."); i > 0 {
			cands = append(cands, "*"+host[i:])
		}
	}
	cands = append(cands, "")
	for _, h := range cands {
		root := r.hosts[h]
		if root == nil {
			continue
		}
		params := paramBuf[:0]
		if node := matchNode(root, segs, 0, &params); node != nil && len(node.routes) > 0 {
			if rt := node.routeFor(method); rt != nil {
				if !hostRouting {
					r.maybeCacheTemplate(method, rt, params)
				}
				return rt, params, nil
			}
			if method == "HEAD" {
				if rt := node.routeFor("GET"); rt != nil {
					if !hostRouting {
						r.maybeCacheTemplate(method, rt, params)
					}
					return rt, params, nil
				}
			}
			return nil, nil, allowList(node.routes)
		}
	}
	// 405 check on static table.
	var allow []string
	for _, rt := range r.staticList {
		if normPath(rt.Pattern, r.strict) == path && (rt.Host == "" || rt.Host == host) {
			allow = append(allow, rt.Method)
		}
	}
	if len(allow) > 0 {
		sort.Strings(allow)
		return nil, nil, dedup(allow)
	}
	return nil, nil, nil
}

func (r *router) hostCandidates(host string) []string {
	out := []string{host}
	if i := strings.Index(host, "."); i > 0 {
		out = append(out, "*"+host[i:])
	}
	out = append(out, "")
	return out
}

func matchNode(n *trieNode, segs []string, i int, params *[]param) *trieNode {
	if i == len(segs) {
		if len(n.routes) > 0 {
			return n
		}
		if n.param != nil && n.paramOpt && len(n.param.routes) > 0 {
			*params = append(*params, param{n.paramKey, ""})
			return n.param
		}
		if n.wild != nil && len(n.wild.routes) > 0 {
			*params = append(*params, param{n.wildKey, ""})
			return n.wild
		}
		return nil
	}
	seg := segs[i]
	// static > param > wildcard, with backtracking.
	if child := n.lookupChild(seg); child != nil {
		if hit := matchNode(child, segs, i+1, params); hit != nil {
			return hit
		}
	}
	if n.param != nil && constraintOK(n.constr, n.re, seg) {
		*params = append(*params, param{n.paramKey, seg})
		if hit := matchNode(n.param, segs, i+1, params); hit != nil {
			return hit
		}
		*params = (*params)[:len(*params)-1]
	}
	if n.wild != nil {
		*params = append(*params, param{n.wildKey, strings.Join(segs[i:], "/")})
		return n.wild
	}
	return nil
}

func allowList(routes []routeEntry) []string {
	var out []string
	hasGET := false
	for _, e := range routes {
		out = append(out, e.method)
		if e.method == "GET" {
			hasGET = true
		}
	}
	if hasGET {
		out = append(out, "HEAD")
	}
	out = append(out, "OPTIONS")
	sort.Strings(out)
	return dedup(out)
}

func dedup(in []string) []string {
	out := in[:0]
	var prev string
	for _, s := range in {
		if s != prev {
			out = append(out, s)
			prev = s
		}
	}
	return out
}

func stripPort(host string) string {
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}

// ---- registration API ----

func (a *App) addRoute(method, host, pattern, name string, mw []Middleware, h Handler) *Route {
	method = strings.ToUpper(method)
	if _, ok := a.methods.byName[method]; !ok {
		a.RegisterMethod(method, Method{Body: BodyOptional})
	}
	if pattern == "*" {
		pattern = "/*wildcard"
	}
	if !strings.HasPrefix(pattern, "/") {
		pattern = "/" + pattern
	}
	rt := &Route{Method: method, Pattern: pattern, Name: name, Host: host,
		handler: a.chain(h, mw), app: a, skipAuth: isSkipHandler(h)}
	a.router.add(rt)
	a.mu.Lock()
	a.routes = append(a.routes, rt)
	a.mu.Unlock()
	for _, fn := range a.hooks.OnRoute {
		fn(rt)
	}
	return rt
}

// Route starts a pipeline route builder: app.Route("POST","/x").Use(...).Then(...)
func (a *App) Route(method, path string) *RouteBuilder {
	return &RouteBuilder{app: a, method: strings.ToUpper(method), path: path}
}

// Method registers a handler for any (including custom) HTTP method.
func (a *App) Method(method, path string, h Handler) *Route {
	return a.addRoute(method, "", path, "", nil, h)
}

func (g *Group) route(method, path string, h Handler) *Route {
	return g.app.addRoute(method, g.host, joinPath(g.prefix, path), "", g.mw, h)
}

// Method registers a handler in the group for any method.
func (g *Group) Method(method, path string, h Handler) *Route {
	return g.route(strings.ToUpper(method), path, h)
}

// All registers a handler for every registered method.
func (a *App) All(path string, h Handler) {
	for _, m := range a.methods.order {
		a.addRoute(m, "", path, "", nil, h)
	}
}

// Routes returns all registered routes (introspection/OpenAPI). The
// slice is a copy, safe to hold while routes are registered.
func (a *App) Routes() []*Route {
	a.router.mu.RLock()
	defer a.router.mu.RUnlock()
	out := make([]*Route, len(a.router.all))
	copy(out, a.router.all)
	return out
}

// URLFor builds a URL for a named route.
func (a *App) URLFor(name string, params map[string]string) (string, error) {
	a.router.mu.RLock()
	rt := a.router.named[name]
	a.router.mu.RUnlock()
	if rt == nil {
		return "", fmt.Errorf("vayu: no route named %q", name)
	}
	var b strings.Builder
	for _, seg := range splitPath(rt.Pattern) {
		b.WriteByte('/')
		kind, key, _ := parseSegment(seg)
		if kind == "static" {
			b.WriteString(seg)
		} else {
			v, ok := params[key]
			if !ok {
				return "", fmt.Errorf("vayu: missing param %q for route %q", key, name)
			}
			b.WriteString(v)
		}
	}
	if b.Len() == 0 {
		return "/", nil
	}
	return b.String(), nil
}

// Named registers a named route.
func (a *App) Named(name, method, path string, h Handler) *Route {
	return a.addRoute(method, "", path, name, nil, h)
}

// Method helpers — every standard + extension method.
func (a *App) Get(p string, h Handler) *Route     { return a.Method("GET", p, h) }
func (a *App) Head(p string, h Handler) *Route    { return a.Method("HEAD", p, h) }
func (a *App) Post(p string, h Handler) *Route    { return a.Method("POST", p, h) }
func (a *App) Put(p string, h Handler) *Route     { return a.Method("PUT", p, h) }
func (a *App) Patch(p string, h Handler) *Route   { return a.Method("PATCH", p, h) }
func (a *App) Delete(p string, h Handler) *Route  { return a.Method("DELETE", p, h) }
func (a *App) Options(p string, h Handler) *Route { return a.Method("OPTIONS", p, h) }
func (a *App) Trace(p string, h Handler) *Route   { return a.Method("TRACE", p, h) }
func (a *App) Connect(p string, h Handler) *Route { return a.Method("CONNECT", p, h) }
func (a *App) Query(p string, h Handler) *Route   { return a.Method("QUERY", p, h) }
func (a *App) Exchange(p string, h Handler) *Route {
	return a.Method("EXCHANGE", p, h)
}
func (a *App) Propfind(p string, h Handler) *Route { return a.Method("PROPFIND", p, h) }
func (a *App) Purge(p string, h Handler) *Route    { return a.Method("PURGE", p, h) }

func (g *Group) Get(p string, h Handler) *Route    { return g.route("GET", p, h) }
func (g *Group) Post(p string, h Handler) *Route   { return g.route("POST", p, h) }
func (g *Group) Put(p string, h Handler) *Route    { return g.route("PUT", p, h) }
func (g *Group) Patch(p string, h Handler) *Route  { return g.route("PATCH", p, h) }
func (g *Group) Delete(p string, h Handler) *Route { return g.route("DELETE", p, h) }
func (g *Group) Query(p string, h Handler) *Route  { return g.route("QUERY", p, h) }
func (g *Group) Exchange(p string, h Handler) *Route {
	return g.route("EXCHANGE", p, h)
}
