package vayu

import (
	"regexp"
	"strings"
)

// Param route cache.
//
// Repeat requests to a param route normally pay splitPathInto plus a
// trie walk (per-segment child lookup, constraint checks, backtracking).
// This cache memoises the *shape* of a successful trie match as a
// template — the sequence of static segments and param slots of the
// matched route — keyed by method + first static segment (or the empty
// bucket for param-first routes). A hit re-validates the request path
// against the template by scanning segments in place: no split, no trie
// walk, no static-table lookup, params written into the caller's buffer.
//
// A template is stored only for shapes whose outcome is deterministic
// given the key and the path segments:
//
//   - host routing inactive (no host-scoped routes at all) and the
//     route itself is any-host;
//   - 1..8 params, at most 16 segments, no wildcard, no optional param;
//   - every param node's key/constraint in the trie equals the route
//     pattern's (the trie keeps the first-registered param name and
//     constraint per node, so a later route sharing that node with a
//     different name/constraint is not cached);
//   - the total number of static siblings at param positions is small
//     enough to snapshot (see below).
//
// Everything else (wildcard, optional, host-specific, ambiguous shared
// param nodes, 404/405 outcomes, HEAD->GET static fallback) falls back
// to the trie exactly as before. Only successful matches are cached.
//
// Why a hit is semantics-preserving: the template snapshots, for each
// param position, the names of all static siblings at that trie node
// ("forbidden" values). A hit requires every static segment to match
// exactly, every constraint to pass, and no param value to equal a
// static sibling. Under those conditions the trie walk is forced: at
// static positions the static branch is tried first and the template
// proves it reaches a node holding the route for the method; at param
// positions no static branch can be taken (the value is not a static
// sibling) and the constraint passes, so the param branch is taken;
// wildcard branches are only reached on failure, which the template
// excludes. The same argument shows at most one template in a bucket
// can validate a given path (at the first position where two templates
// differ in kind, the param template's forbidden set contains the other
// template's static segment), so bucket scan order does not matter, and
// a static route for the exact path always forces a bail at the first
// param position — static precedence is preserved even though the hit
// path runs before the static table.
//
// Invalidation: every route registration bumps the router generation
// (under the router lock) and templates carry the generation they were
// stored under; a stale generation never hits. Snapshots are immutable
// and published via atomic pointer (copy-on-write on store, which only
// happens on a miss), so the hit path is lock-free and safe against
// concurrent registration: a hit racing a registration linearises
// before it. Memory is bounded by Capacity (clear-on-full eviction);
// keys and sibling names are copied from registered patterns, never
// retained from request paths.

const (
	// defaultRouteCacheCapacity bounds cached templates. Templates are
	// per route shape, not per request, so a few hundred cover typical
	// apps; 1024 entries cost well under a megabyte worst case.
	defaultRouteCacheCapacity = 1024
	maxRouteCacheCapacity     = 65536
	maxTemplateSegments       = 16
	maxTemplateParams         = 8
	// maxTemplateSiblings bounds the forbidden-name snapshot across all
	// param positions of one template; wider fanout is not cached.
	maxTemplateSiblings = 64
	// maxCacheBucket bounds templates sharing one key; the hit path
	// scans the bucket linearly.
	maxCacheBucket = 32
	// maxCacheKeyBytes bounds the first-segment key copied into the cache.
	maxCacheKeyBytes = 128
)

// RouteCacheConfig configures the param route cache. The zero value is
// the default: enabled, capacity defaultRouteCacheCapacity. It is
// normally set once at construction (Config.RouteCache); changing it
// later is safe but clears cached templates.
type RouteCacheConfig struct {
	// Enabled: nil means enabled (the default); point it at false to
	// disable the cache and always walk the trie.
	Enabled *bool
	// Capacity bounds the number of cached route templates.
	// 0 means the default (1024); negative disables the cache;
	// values above 65536 are clamped.
	Capacity int
}

// setCacheConfig applies cfg and drops any cached templates.
func (r *router) setCacheConfig(cfg RouteCacheConfig) {
	enabled := cfg.Enabled == nil || *cfg.Enabled
	capacity := cfg.Capacity
	switch {
	case capacity == 0:
		capacity = defaultRouteCacheCapacity
	case capacity < 0:
		enabled, capacity = false, 0
	case capacity > maxRouteCacheCapacity:
		capacity = maxRouteCacheCapacity
	}
	r.cacheEnabled.Store(enabled)
	r.cacheCapacity.Store(int64(capacity))
	r.cacheMu.Lock()
	r.cacheSnap.Store(nil)
	r.cacheParamFirst.Store(false)
	r.cacheMu.Unlock()
}

type templateSeg struct {
	static    string // segment text when param is false
	param     bool   //
	key       string // param name
	constr    string // param constraint ("" = any non-empty)
	re        *regexp.Regexp
	forbidden []string // static sibling names at this param position
}

type routeTemplate struct {
	route   *Route
	segs    []templateSeg
	nParams int
}

type cacheKey struct{ method, first string }

// maxCacheEntriesFlat bounds the linear-scan bucket index; snapshots
// with more buckets use the map (hashing wins once the scan gets long).
const maxCacheEntriesFlat = 16

type cacheBucketEntry struct {
	key   cacheKey
	tmpls []*routeTemplate
}

type routeCacheSnapshot struct {
	gen     uint64
	buckets map[cacheKey][]*routeTemplate
	// entries mirrors buckets as a slice for small snapshots, where
	// scanning beats hashing the two-string key. Scan order does not
	// matter (see the package comment: at most one template in a
	// bucket can validate a path, and buckets are key-disjoint).
	entries []cacheBucketEntry
	count   int
}

func (s *routeCacheSnapshot) bucket(key cacheKey) []*routeTemplate {
	if len(s.entries) <= maxCacheEntriesFlat {
		for i := range s.entries {
			if s.entries[i].key == key {
				return s.entries[i].tmpls
			}
		}
		return nil
	}
	return s.buckets[key]
}

// cacheLookup tries the template cache for a normalised path (trailing
// slash already handled by match) with host routing inactive. On a hit
// it returns the route and params written into paramBuf.
func (r *router) cacheLookup(method, path string, paramBuf []param) (*Route, []param, bool) {
	if !r.cacheEnabled.Load() || len(path) < 2 || path[0] != '/' {
		return nil, nil, false
	}
	snap := r.cacheSnap.Load()
	if snap == nil || snap.gen != r.gen.Load() {
		return nil, nil, false
	}
	rest := path[1:]
	first := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		first = rest[:i]
	}
	if first == "" {
		return nil, nil, false
	}
	if bucket := snap.bucket(cacheKey{method, first}); len(bucket) > 0 {
		if rt, params, ok := applyBucket(bucket, path, paramBuf); ok {
			return rt, params, true
		}
	}
	if r.cacheParamFirst.Load() {
		if bucket := snap.bucket(cacheKey{method, ""}); len(bucket) > 0 {
			if rt, params, ok := applyBucket(bucket, path, paramBuf); ok {
				return rt, params, true
			}
		}
	}
	return nil, nil, false
}

func applyBucket(bucket []*routeTemplate, path string, paramBuf []param) (*Route, []param, bool) {
	for _, tmpl := range bucket {
		if params, ok := tmpl.apply(path, paramBuf); ok {
			return tmpl.route, params, true
		}
	}
	return nil, nil, false
}

// apply validates path against the template segment by segment without
// splitting it. Param values are substrings of path, as in the trie
// walk. Nothing is written to paramBuf unless the whole template
// matches.
func (t *routeTemplate) apply(path string, paramBuf []param) ([]param, bool) {
	rest := path[1:] // leading '/' verified by cacheLookup
	var vals [maxTemplateParams]param
	nv := 0
	for i := range t.segs {
		seg := &t.segs[i]
		var s string
		if i == len(t.segs)-1 {
			if strings.IndexByte(rest, '/') >= 0 {
				return nil, false
			}
			s = rest
		} else {
			j := strings.IndexByte(rest, '/')
			if j < 0 {
				return nil, false
			}
			s, rest = rest[:j], rest[j+1:]
		}
		if s == "" {
			return nil, false
		}
		if seg.param {
			if !constraintOK(seg.constr, seg.re, s) {
				return nil, false
			}
			for _, f := range seg.forbidden {
				if f == s {
					// A static sibling exists for this value; the
					// trie might prefer it (or 405 on it). Bail.
					return nil, false
				}
			}
			vals[nv] = param{seg.key, s}
			nv++
		} else if s != seg.static {
			return nil, false
		}
	}
	params := append(paramBuf[:0], vals[:nv]...)
	return params, true
}

// maybeCacheTemplate stores a template for a successful trie match when
// the shape is cacheable (see the package comment above). The caller
// holds the router read lock and has established that host routing is
// inactive; observed is the params the trie walk produced.
func (r *router) maybeCacheTemplate(method string, route *Route, observed []param) {
	if !r.cacheEnabled.Load() || r.cacheCapacity.Load() <= 0 {
		return
	}
	if route.Host != "" || len(method) > 32 {
		return
	}
	segs := splitPath(route.Pattern)
	if len(segs) == 0 || len(segs) > maxTemplateSegments {
		return
	}
	root := r.hosts[""]
	if root == nil {
		return
	}
	tmpl := &routeTemplate{route: route}
	node := root
	siblings := 0
	for _, seg := range segs {
		kind, name, constr := parseSegment(seg)
		switch kind {
		case "static":
			if seg == "" {
				return
			}
			child := node.lookupChild(seg)
			if child == nil {
				return
			}
			tmpl.segs = append(tmpl.segs, templateSeg{static: seg})
			node = child
		case "param":
			if strings.HasSuffix(name, "?") || node.param == nil || node.paramOpt ||
				node.paramKey != name || node.constr != constr {
				return
			}
			forbidden := node.staticSiblingNames()
			siblings += len(forbidden)
			if siblings > maxTemplateSiblings {
				return
			}
			tmpl.segs = append(tmpl.segs, templateSeg{
				param: true, key: name, constr: constr, re: node.re, forbidden: forbidden,
			})
			tmpl.nParams++
			node = node.param
		default: // wildcard
			return
		}
	}
	if tmpl.nParams == 0 || tmpl.nParams > maxTemplateParams {
		return
	}
	if node.routeFor(method) != route &&
		!(method == "HEAD" && node.routeFor("GET") == route) {
		return
	}
	// The observed params must be exactly the template's param keys;
	// anything else means the match did not come through this shape.
	if len(observed) != tmpl.nParams {
		return
	}
	pi := 0
	for i := range tmpl.segs {
		if tmpl.segs[i].param {
			if observed[pi].key != tmpl.segs[i].key {
				return
			}
			pi++
		}
	}
	first := ""
	if !tmpl.segs[0].param {
		first = tmpl.segs[0].static
		if len(first) > maxCacheKeyBytes {
			return
		}
	}
	r.storeTemplate(cacheKey{method, first}, tmpl)
}

// storeTemplate publishes tmpl under key, copy-on-write. The caller
// holds the router read lock, so the generation is stable; cacheMu
// serialises concurrent stores.
func (r *router) storeTemplate(key cacheKey, tmpl *routeTemplate) {
	gen := r.gen.Load()
	capacity := int(r.cacheCapacity.Load())
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	if !r.cacheEnabled.Load() || capacity <= 0 {
		return
	}
	snap := r.cacheSnap.Load()
	if snap == nil || snap.gen != gen {
		snap = &routeCacheSnapshot{gen: gen, buckets: map[cacheKey][]*routeTemplate{}}
	}
	for _, existing := range snap.buckets[key] {
		if existing.route == tmpl.route {
			return // already cached under this key
		}
	}
	if len(snap.buckets[key]) >= maxCacheBucket {
		return
	}
	if snap.count >= capacity {
		// Clear-on-full: bounded memory, no per-entry bookkeeping.
		snap = &routeCacheSnapshot{gen: gen, buckets: map[cacheKey][]*routeTemplate{}}
	}
	buckets := make(map[cacheKey][]*routeTemplate, len(snap.buckets)+1)
	for k, v := range snap.buckets {
		buckets[k] = v
	}
	bucket := make([]*routeTemplate, len(snap.buckets[key]), len(snap.buckets[key])+1)
	copy(bucket, snap.buckets[key])
	buckets[key] = append(bucket, tmpl)
	entries := make([]cacheBucketEntry, 0, len(buckets))
	for k, v := range buckets {
		entries = append(entries, cacheBucketEntry{k, v})
	}
	r.cacheSnap.Store(&routeCacheSnapshot{gen: gen, buckets: buckets, entries: entries, count: snap.count + 1})
	if key.first == "" {
		r.cacheParamFirst.Store(true)
	}
}

// cacheEntryCount reports the number of templates in the current
// snapshot (0 when stale or empty). For tests and diagnostics.
func (r *router) cacheEntryCount() int {
	snap := r.cacheSnap.Load()
	if snap == nil || snap.gen != r.gen.Load() {
		return 0
	}
	return snap.count
}

// ---- ctx-local last-route memo ----
//
// Repeated requests to the same route are the common case on a
// keep-alive connection (polling, health checks, API clients), and a
// pooled ctx usually serves them back to back. The memo remembers the
// last route this ctx matched so the next dispatch can skip the
// bucket/static-table lookup entirely:
//
//   - static route: exact method + exact request path;
//   - param route: the route's template, re-validated against the new
//     path by template.apply (fresh params extracted every time, so
//     no param value ever leaks across requests).
//
// Safety: the memo carries the router generation it was stored under
// and never hits after a registration bumps it; it only engages when
// host routing is inactive (host is then ignored by match, so it need
// not be part of the key); a param memo additionally requires the
// route cache to still be enabled. The stored method is a canonical
// literal (or a bounded clone) and the stored static path is a bounded
// clone — never a view into a connection buffer that will be reused
// for the next request, which could otherwise alias different bytes.
// Memory is bounded by one route/template pointer plus <=256 bytes of
// path per pooled ctx. A miss or a 404/405 leaves the memo untouched
// (it stays valid for a later repeat); a different matched route
// replaces it. Wildcard/optional/host routes are never memoised.
//
// Config knob: Config.RouteMemo *bool (nil = enabled), wired at
// construction mirroring Config.RouteCache. Default is ON.

// maxMemoPathBytes bounds the cloned static path kept in the memo.
const maxMemoPathBytes = 256

// SetRouteMemoEnabled turns the ctx-local last-route memo on or off.
// Default on. Disabling takes effect on the next dispatch; existing
// memos are ignored while disabled.
func (a *App) SetRouteMemoEnabled(on bool) { a.router.memoEnabled.Store(on) }

// canonicalMethod returns a method string safe to retain: a literal for
// known methods, a bounded clone otherwise ("" = do not memoise).
func canonicalMethod(m string) string {
	switch m {
	case "GET":
		return "GET"
	case "POST":
		return "POST"
	case "PUT":
		return "PUT"
	case "PATCH":
		return "PATCH"
	case "DELETE":
		return "DELETE"
	case "HEAD":
		return "HEAD"
	case "OPTIONS":
		return "OPTIONS"
	case "QUERY":
		return "QUERY"
	case "CONNECT":
		return "CONNECT"
	case "TRACE":
		return "TRACE"
	case "EXCHANGE":
		return "EXCHANGE"
	}
	if len(m) == 0 || len(m) > 32 {
		return ""
	}
	return strings.Clone(m)
}

// matchCtx is match for a dispatch ctx, with the last-route memo in
// front. Semantics are identical to match; see the memo comment above.
func (r *router) matchCtx(c *ctx) (*Route, []param, []string) {
	if c.memoRoute != nil && c.memoRouter == r && r.memoEnabled.Load() && !r.hostRouting.Load() &&
		c.memoGen == r.gen.Load() && c.memoMethod == c.method {
		if c.memoTmpl != nil {
			if r.cacheEnabled.Load() {
				norm := c.path
				if !r.strict && len(norm) > 1 && norm[len(norm)-1] == '/' {
					norm = norm[:len(norm)-1]
				}
				if len(norm) >= 2 && norm[0] == '/' {
					if params, ok := c.memoTmpl.apply(norm, c.paramBuf[:0]); ok {
						return c.memoRoute, params, nil
					}
				}
			}
		} else if c.memoPath == c.path {
			return c.memoRoute, nil, nil
		}
	}
	route, params, allow := r.match(c.method, c.host, c.path, c.paramBuf[:0])
	if route != nil && r.memoEnabled.Load() && !r.hostRouting.Load() {
		r.storeMemo(c, route, params)
	}
	return route, params, allow
}

// storeMemo records route as c's last matched route when its shape is
// memoisable; otherwise it clears any previous memo.
func (r *router) storeMemo(c *ctx, route *Route, params []param) {
	method := canonicalMethod(c.method)
	if method == "" {
		c.memoRoute, c.memoTmpl, c.memoPath = nil, nil, ""
		return
	}
	if len(params) > 0 {
		tmpl := r.templateForRoute(c.method, c.path, route)
		if tmpl == nil {
			c.memoRoute, c.memoTmpl, c.memoPath = nil, nil, ""
			return
		}
		c.memoRoute, c.memoTmpl, c.memoPath = route, tmpl, ""
	} else {
		if strings.ContainsAny(route.Pattern, ":*") || len(c.path) > maxMemoPathBytes {
			c.memoRoute, c.memoTmpl, c.memoPath = nil, nil, ""
			return
		}
		if c.memoPath != c.path {
			c.memoPath = strings.Clone(c.path)
		}
		c.memoRoute, c.memoTmpl = route, nil
	}
	c.memoMethod = method
	c.memoRouter = r
	c.memoGen = r.gen.Load()
}

// templateForRoute finds the cached template for route under method,
// or nil when the route shape is not cached (wildcard, optional, ...).
func (r *router) templateForRoute(method, path string, route *Route) *routeTemplate {
	snap := r.cacheSnap.Load()
	if snap == nil || snap.gen != r.gen.Load() {
		return nil
	}
	norm := path
	if !r.strict && len(norm) > 1 && norm[len(norm)-1] == '/' {
		norm = norm[:len(norm)-1]
	}
	first := ""
	if len(norm) >= 2 && norm[0] == '/' {
		rest := norm[1:]
		first = rest
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			first = rest[:i]
		}
	}
	for _, key := range [2]cacheKey{{method, first}, {method, ""}} {
		for _, tmpl := range snap.bucket(key) {
			if tmpl.route == route {
				return tmpl
			}
		}
	}
	return nil
}
