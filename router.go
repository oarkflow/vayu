package vayu

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Route is a registered route.
type Route struct {
	Method    string
	Pattern   string
	Name      string
	Host      string
	handler   Handler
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

type trieNode struct {
	static   map[string]*trieNode
	param    *trieNode
	paramKey string
	paramOpt bool
	constr   string
	re       *regexp.Regexp
	wild     *trieNode
	wildKey  string
	routes   map[string]*Route // method -> route
}

func (n *trieNode) child(seg string) *trieNode {
	if n.static == nil {
		n.static = map[string]*trieNode{}
	}
	c, ok := n.static[seg]
	if !ok {
		c = &trieNode{}
		n.static[seg] = c
	}
	return c
}

type router struct {
	strict bool
	hosts  map[string]*trieNode // host pattern -> root ("" = any)
	// Static fast path: nested maps avoid key-concat allocation.
	staticAny  map[string]map[string]*Route            // method -> path
	staticHost map[string]map[string]map[string]*Route // host -> method -> path
	staticList []*Route
	named      map[string]*Route
	all        []*Route
}

func newRouter(strict bool) *router {
	return &router{strict: strict, hosts: map[string]*trieNode{},
		staticAny:  map[string]map[string]*Route{},
		staticHost: map[string]map[string]map[string]*Route{},
		named:      map[string]*Route{}}
}

func (r *router) staticLookup(method, host, path string) *Route {
	if host != "" {
		if byMethod := r.staticHost[host]; byMethod != nil {
			if rt := byMethod[method][path]; rt != nil {
				return rt
			}
		}
	}
	return r.staticAny[method][path]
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
	if node.routes == nil {
		node.routes = map[string]*Route{}
	}
	node.routes[route.Method] = route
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

func constraintOK(constr string, re *regexp.Regexp, v string) bool {
	switch constr {
	case "":
		return v != ""
	case "int":
		_, err := strconv.ParseInt(v, 10, 64)
		return err == nil
	case "uint":
		if v == "" {
			return false
		}
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return false
			}
		}
		_, err := strconv.ParseUint(v, 10, 64)
		return err == nil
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
func (r *router) match(method, host, path string, paramBuf []param) (*Route, []param, []string) {
	if !r.strict && len(path) > 1 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}
	if len(r.staticHost) > 0 || len(r.hosts) > 1 {
		host = stripPort(host)
	} else {
		host = ""
	}
	// Tier 0: static fast path (exact host, then any-host).
	if rt := r.staticLookup(method, host, path); rt != nil {
		return rt, nil, nil
	}
	if method == "HEAD" {
		if rt := r.staticLookup("GET", host, path); rt != nil {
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
			if rt := node.routes[method]; rt != nil {
				return rt, params, nil
			}
			if method == "HEAD" {
				if rt := node.routes["GET"]; rt != nil {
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
	if child := n.static[seg]; child != nil {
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

func allowList(routes map[string]*Route) []string {
	var out []string
	for m := range routes {
		out = append(out, m)
	}
	if routes["GET"] != nil {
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
		handler: a.chain(h, mw), skipAuth: isSkipHandler(h)}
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

// Routes returns all registered routes (introspection/OpenAPI).
func (a *App) Routes() []*Route { return a.router.all }

// URLFor builds a URL for a named route.
func (a *App) URLFor(name string, params map[string]string) (string, error) {
	rt := a.router.named[name]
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
