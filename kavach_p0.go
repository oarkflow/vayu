package vayu

import (
	"errors"
	"fmt"
	"mime"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Kavach P0a: fail-closed Hardened mode, internal-surface guards,
// startup security self-report, and contained static file serving.
//
// Lean-path invariant: none of this runs per request for apps/routes
// that do not opt in. Validation happens once at startup; guards wrap
// only the internal surfaces that mount them.

// minAuthSecretBytes is the minimum AuthSecret length under Hardened.
const minAuthSecretBytes = 32

// Per-app bookkeeping kept out of the App struct: whether Use() was
// called after the first route (global middleware is chained into a
// route at registration time, so late Use() silently misses earlier
// routes) and which internal surfaces were mounted (for the report).
var (
	lateUseApps     sync.Map // *App -> bool
	internalMu      sync.Mutex
	internalByApp   = map[*App][]string{}
	securityWarnLog = func(a *App, msg string) {
		a.Logger().Warn(msg, Map{"security": "kavach-p0"})
	}
)

func (a *App) noteLateUse() {
	if len(a.routes) > 0 {
		lateUseApps.Store(a, true)
	}
}

func (a *App) usedLateMiddleware() bool {
	_, ok := lateUseApps.Load(a)
	return ok
}

func (a *App) noteInternalSurface(name string) {
	internalMu.Lock()
	defer internalMu.Unlock()
	for _, n := range internalByApp[a] {
		if n == name {
			return
		}
	}
	internalByApp[a] = append(internalByApp[a], name)
}

func (a *App) internalSurfaces() []string {
	internalMu.Lock()
	defer internalMu.Unlock()
	out := append([]string{}, internalByApp[a]...)
	sort.Strings(out)
	return out
}

// securityProblems lists every fail-closed violation in the current
// configuration. Empty means the app may start.
func (a *App) securityProblems() []string {
	var probs []string
	if a.cfg.Hardened {
		if hardenerFn == nil {
			probs = append(probs, "Config.Hardened is set but no hardener is registered: "+
				"import the mw package (import _ \"github.com/oarkflow/vayu/mw\") so default-deny auth is actually installed; "+
				"refusing to serve with Hardened silently meaning no auth")
		}
		if !a.cfg.HardenedNoAuth && len(a.cfg.AuthSecret) < minAuthSecretBytes {
			probs = append(probs, fmt.Sprintf(
				"Config.Hardened requires AuthSecret of at least %d bytes (got %d), "+
					"or the explicit Config.HardenedNoAuth opt-out for deployments that authenticate elsewhere",
				minAuthSecretBytes, len(a.cfg.AuthSecret)))
		}
		if a.usedLateMiddleware() {
			probs = append(probs, "Use()/UseNamed() was called after routes were registered: "+
				"global middleware is chained at route registration, so earlier routes would run without it; "+
				"move Use() before the first route")
		}
	}
	return probs
}

// validateSecurityStartup is the startup gate, called from startup()
// so every Listen/Start/Serve entry point fails closed the same way.
func (a *App) validateSecurityStartup() error {
	if probs := a.securityProblems(); len(probs) > 0 {
		return errors.New("vayu: refusing to start (fail-closed): " + strings.Join(probs, "; "))
	}
	if a.cfg.Hardened && a.cfg.HardenedNoAuth {
		securityWarnLog(a, "WARNING: HardenedNoAuth is set: hardened network limits are on but "+
			"default-deny authentication is DISABLED; every route is reachable without credentials "+
			"unless you authenticate elsewhere")
	}
	if !a.cfg.Hardened && a.usedLateMiddleware() {
		securityWarnLog(a, "WARNING: Use() was called after routes were registered; "+
			"earlier routes do not run that middleware (this is a startup error under Hardened)")
	}
	return nil
}

// checkPlainHTTP gates plain-HTTP serving under Hardened. TLS and
// Unix-socket entry points do not call it.
func (a *App) checkPlainHTTP() error {
	if a.cfg.Hardened && !a.cfg.AllowPlainHTTP {
		return errors.New("vayu: refusing to serve plain HTTP under Config.Hardened: " +
			"use ListenTLS/StartTLS, or set Config.AllowPlainHTTP to acknowledge plain HTTP " +
			"(e.g. TLS terminated by a trusted local proxy)")
	}
	return nil
}

// SecurityReport is the startup security self-report: what is on,
// what is off, and what to fix. It never contains secret material.
type SecurityReport struct {
	Hardened           bool
	HardenerRegistered bool
	AuthSecretStrong   bool // >= 32 bytes; the secret itself is never reported
	NoAuth             bool // HardenedNoAuth explicit opt-out
	PlainHTTPAllowed   bool // AllowPlainHTTP acknowledgement
	LateUse            bool // Use() after first route
	InternalSurfaces   []string
	Warnings           []string
	Errors             []string
}

// SecurityReport returns the app's current security posture. It is
// printed at Listen time unless DisableStartupMessage is set.
func (a *App) SecurityReport() SecurityReport {
	r := SecurityReport{
		Hardened:           a.cfg.Hardened,
		HardenerRegistered: hardenerFn != nil,
		AuthSecretStrong:   len(a.cfg.AuthSecret) >= minAuthSecretBytes,
		NoAuth:             a.cfg.HardenedNoAuth,
		PlainHTTPAllowed:   a.cfg.AllowPlainHTTP,
		LateUse:            a.usedLateMiddleware(),
		InternalSurfaces:   a.internalSurfaces(),
		Errors:             a.securityProblems(),
	}
	if a.cfg.Hardened && a.cfg.HardenedNoAuth {
		r.Warnings = append(r.Warnings, "HardenedNoAuth: default-deny authentication is DISABLED")
	}
	if a.cfg.Hardened && a.cfg.AllowPlainHTTP {
		r.Warnings = append(r.Warnings, "AllowPlainHTTP: plain HTTP serving acknowledged under Hardened")
	}
	if !a.cfg.Hardened && r.LateUse {
		r.Warnings = append(r.Warnings, "Use() after routes registered: earlier routes miss that middleware")
	}
	if !a.cfg.Hardened {
		r.Warnings = append(r.Warnings, "Hardened is off: no default-deny auth or hardened network limits")
	}
	return r
}

func (r SecurityReport) String() string {
	var b strings.Builder
	b.WriteString("vayu security: ")
	if r.Hardened {
		b.WriteString("hardened")
	} else {
		b.WriteString("not hardened")
	}
	fmt.Fprintf(&b, " hardener=%v authSecretStrong=%v noAuth=%v plainHTTPAllowed=%v lateUse=%v",
		r.HardenerRegistered, r.AuthSecretStrong, r.NoAuth, r.PlainHTTPAllowed, r.LateUse)
	if len(r.InternalSurfaces) > 0 {
		fmt.Fprintf(&b, " internalSurfaces=[%s] (loopback-or-auth by default)",
			strings.Join(r.InternalSurfaces, " "))
	}
	for _, w := range r.Warnings {
		b.WriteString("\n  WARNING: " + w)
	}
	for _, e := range r.Errors {
		b.WriteString("\n  ERROR: " + e)
	}
	return b.String()
}

// ---- Internal surfaces: loopback-or-auth by default ----

// InternalSurfaceConfig controls who may reach an internal surface
// (metrics, pprof, manifest, OpenAPI/Swagger, GraphQL, ...).
// The zero value is the safe default: loopback clients only
// (Unix-socket clients count as local). Set AllowRemote to expose
// the surface to any client, or supply Auth middleware to require
// authentication from every client (loopback included).
type InternalSurfaceConfig struct {
	AllowRemote bool
	Auth        Middleware
}

// InternalSurfaceOption configures an internal surface mount.
type InternalSurfaceOption func(*InternalSurfaceConfig)

// InternalAllowRemote exposes the surface to non-loopback clients
// without authentication. Explicit opt-in; prefer InternalAuth.
func InternalAllowRemote(v bool) InternalSurfaceOption {
	return func(c *InternalSurfaceConfig) { c.AllowRemote = v }
}

// InternalAuth requires the given authentication middleware on the
// surface, for loopback and remote clients alike.
func InternalAuth(mw Middleware) InternalSurfaceOption {
	return func(c *InternalSurfaceConfig) { c.Auth = mw }
}

// InternalSurfaceGuard builds the guard middleware for a named
// internal surface and records the surface for SecurityReport.
// Exported so subpackages (mw/pprof) share the exact same policy.
func InternalSurfaceGuard(a *App, name string, opts ...InternalSurfaceOption) Middleware {
	cfg := InternalSurfaceConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	if a != nil {
		a.noteInternalSurface(name)
	}
	if cfg.Auth != nil {
		return cfg.Auth
	}
	if cfg.AllowRemote {
		return func(next Handler) Handler { return next }
	}
	return loopbackOnlyMiddleware(name)
}

// loopbackOnlyMiddleware denies non-loopback clients. An unknown or
// unparseable remote address fails closed.
func loopbackOnlyMiddleware(surface string) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if isLoopbackClient(c) {
				return next(c)
			}
			return Err(403, surface+" is restricted to loopback clients; "+
				"pass InternalAuth(...) or InternalAllowRemote(true) to expose it")
		}
	}
}

func isLoopbackClient(c Ctx) bool {
	if cc, ok := c.(*ctx); ok && cc.conn != nil {
		if ra := cc.conn.RemoteAddr(); ra != nil && ra.Network() == "unix" {
			return true // local socket, filesystem permissions are the gate
		}
	}
	ip := net.ParseIP(c.RemoteIP())
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback()
}

// ---- Contained static file serving (App.Static-grade) ----

// cleanContainedRel normalizes a request path into a root-relative
// path, rejecting dotfiles (except .well-known) exactly like
// App.Static. Traversal collapses inside the root; symlink escapes
// are rejected by os.OpenRoot at open time.
func cleanContainedRel(rel string) (string, error) {
	rel = strings.TrimPrefix(filepath.Clean("/"+filepath.ToSlash(rel)), "/")
	local := filepath.FromSlash(rel)
	if !filepath.IsLocal(local) || local == "." {
		return "", Err(403, "forbidden")
	}
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".") && seg != ".well-known" {
			return "", Err(404, "not found")
		}
	}
	return local, nil
}

// ServeContainedFile serves dir/rel with App.Static-grade
// containment, dotfile and symlink-escape checks. It is the single
// implementation behind App.Static and mw/staticprecompressed.
func ServeContainedFile(c Ctx, dir, rel string) error {
	return ServeContainedFileAs(c, dir, rel, "")
}

// ServeContainedFileAs is ServeContainedFile with an explicit
// Content-Type (e.g. the uncompressed type for a .gz variant).
func ServeContainedFileAs(c Ctx, dir, rel, contentType string) error {
	cc, ok := c.(*ctx)
	if !ok {
		return Err(500, "contained static serving requires a vayu Ctx")
	}
	local, err := cleanContainedRel(rel)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Err(404, "not found")
	}
	defer root.Close()
	f, err := root.Open(local)
	if err != nil {
		return Err(404, "not found")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return Err(404, "not found")
	}
	if contentType == "" {
		contentType = mime.TypeByExtension(filepath.Ext(local))
	}
	return cc.serveFile(f, info, contentType, "public, max-age=3600")
}

// ContainedFileExists reports whether dir/rel is a regular file
// inside the contained root (same checks as ServeContainedFile).
func ContainedFileExists(dir, rel string) bool {
	local, err := cleanContainedRel(rel)
	if err != nil {
		return false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	info, err := root.Stat(local)
	return err == nil && !info.IsDir()
}
