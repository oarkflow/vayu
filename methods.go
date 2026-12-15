package vayu

import "strings"

// BodyRule describes whether a method carries a body.
type BodyRule int

const (
	BodyOptional BodyRule = iota
	BodyNone
	BodyRequired
	BodyTunnel // CONNECT
)

// Method is a registered HTTP method with semantics that drive caching,
// retries, CORS and workflow safety checks.
type Method struct {
	Name       string
	Safe       bool
	Idempotent bool
	Cacheable  bool
	Body       BodyRule
}

type methodRegistry struct {
	byName map[string]Method
	order  []string
}

func newMethodRegistry() *methodRegistry {
	r := &methodRegistry{byName: map[string]Method{}}
	for _, m := range []Method{
		{"GET", true, true, true, BodyOptional},
		{"HEAD", true, true, true, BodyNone},
		{"POST", false, false, false, BodyOptional},
		{"PUT", false, true, false, BodyOptional},
		{"PATCH", false, false, false, BodyOptional},
		{"DELETE", false, true, false, BodyOptional},
		{"OPTIONS", true, true, false, BodyOptional},
		{"TRACE", true, true, false, BodyNone},
		{"CONNECT", false, false, false, BodyTunnel},
		// QUERY (RFC 10008): safe + idempotent, query in the body.
		{"QUERY", true, true, true, BodyRequired},
		// EXCHANGE: extension method, registered with explicit semantics.
		{"EXCHANGE", false, true, false, BodyRequired},
		// WebDAV / CalDAV family.
		{"PROPFIND", true, true, true, BodyOptional},
		{"PROPPATCH", false, true, false, BodyOptional},
		{"MKCOL", false, true, false, BodyOptional},
		{"COPY", false, true, false, BodyOptional},
		{"MOVE", false, true, false, BodyOptional},
		{"LOCK", false, false, false, BodyOptional},
		{"UNLOCK", false, true, false, BodyOptional},
		{"REPORT", true, true, true, BodyOptional},
		{"PURGE", false, true, false, BodyOptional},
		{"LINK", false, true, false, BodyOptional},
		{"UNLINK", false, true, false, BodyOptional},
	} {
		r.byName[m.Name] = m
		r.order = append(r.order, m.Name)
	}
	return r
}

// RegisterMethod registers (or replaces) a custom HTTP method with its
// semantics. It then routes, caches, retries and appears in Allow
// headers exactly like a standard method.
func (a *App) RegisterMethod(name string, m Method) *App {
	name = strings.ToUpper(strings.TrimSpace(name))
	m.Name = name
	if _, ok := a.methods.byName[name]; !ok {
		a.methods.order = append(a.methods.order, name)
	}
	a.methods.byName[name] = m
	return a
}

// MethodInfo returns the semantics of a method.
func (a *App) MethodInfo(name string) (Method, bool) {
	m, ok := a.methods.byName[strings.ToUpper(name)]
	return m, ok
}

// Methods returns all registered methods.
func (a *App) Methods() []Method {
	out := make([]Method, 0, len(a.methods.order))
	for _, n := range a.methods.order {
		out = append(out, a.methods.byName[n])
	}
	return out
}
