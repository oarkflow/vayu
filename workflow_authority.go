package vayu

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	stdjson "encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Kavach workflow authority (v7.3.0): a workflow definition is code
// with host authority (fs, SQL, egress, credentials), so it is
// treated like code: optionally Ed25519-signed (unsigned refused
// when RequireSigned), and each node runs under a capability grant
// (fs roots, SQL profiles, egress hosts, credential names).
// Enforcement is opt-in via SetWorkflowSecurity; without it legacy
// behaviour is unchanged except auth.require failing closed and
// secret redaction in traces/journals.

// NodeGrant is one node's capability grant. Empty slices grant
// nothing in that dimension.
type NodeGrant struct {
	// FSRoots are directories file.read/file.write may touch
	// (symlinks resolved; the file must stay under a root).
	FSRoots []string
	// SQLProfiles are registered DB names sql.* may use, optionally
	// suffixed ":read" (sql.query only) or ":write" (both).
	SQLProfiles []string
	// EgressHosts are hosts http/email nodes may reach (exact or
	// "*.suffix", optionally host:port).
	EgressHosts []string
	// Credentials are credential names the node may resolve.
	Credentials []string
	// AllowPrivateEgress permits private targets for this node
	// (overrides the node's allowPrivateAddresses config).
	AllowPrivateEgress bool
}

// WorkflowSecurityConfig is set via App.SetWorkflowSecurity.
type WorkflowSecurityConfig struct {
	// RequireSigned refuses workflow definitions without a valid
	// Ed25519 signature from TrustedKeys (load and execute time).
	RequireSigned bool
	TrustedKeys   []ed25519.PublicKey
	// Grants by node name; "*" is the fallback grant. When Grants
	// or DefaultGrant is set, grants are enforced and a node with
	// no grant gets the empty grant (deny fs/SQL/egress/credential).
	Grants       map[string]NodeGrant
	DefaultGrant *NodeGrant
	// TraceData explicitly opts into input/output/config values in
	// execution traces. Default (with security configured): values
	// redacted, keys kept. Secret-keyed values are always redacted.
	TraceData bool
	// Sink receives workflow.deny / admin.action events. A sink
	// error fails the guarded operation closed where noted.
	Sink SecurityEventSink
}

var workflowSecurity sync.Map // *App -> WorkflowSecurityConfig

// SetWorkflowSecurity installs workflow authority policy for the app.
func (a *App) SetWorkflowSecurity(cfg WorkflowSecurityConfig) *App {
	workflowSecurity.Store(a, cfg)
	return a
}

func (a *App) wfSecurity() (WorkflowSecurityConfig, bool) {
	v, ok := workflowSecurity.Load(a)
	if !ok {
		return WorkflowSecurityConfig{}, false
	}
	return v.(WorkflowSecurityConfig), true
}

func (cfg WorkflowSecurityConfig) grantsEnforced() bool {
	return cfg.Grants != nil || cfg.DefaultGrant != nil
}

func (cfg WorkflowSecurityConfig) grantFor(nodeName string) NodeGrant {
	if g, ok := cfg.Grants[nodeName]; ok {
		return g
	}
	if g, ok := cfg.Grants["*"]; ok {
		return g
	}
	if cfg.DefaultGrant != nil {
		return *cfg.DefaultGrant
	}
	return NodeGrant{}
}

func (a *App) wfDeny(cfg WorkflowSecurityConfig, workflow, node, reason string) error {
	if cfg.Sink != nil {
		_ = cfg.Sink.AppendSecurityEvent(SecurityEvent{
			Time: time.Now(), Kind: "workflow.deny", Subject: workflow + "/" + node,
			Detail: map[string]string{"reason": reason},
		})
	}
	return fmt.Errorf("vayu: workflow node %q denied: %s", node, reason)
}

// ---- signed workflow definitions ----

// canonicalWorkflowBytes is the signed form: definition JSON with
// the signature field cleared (encoding/json sorts map keys).
func canonicalWorkflowBytes(def WorkflowDef) ([]byte, error) {
	def.Signature = ""
	return stdjson.Marshal(def)
}

// SignWorkflow returns def with an Ed25519 signature over its
// canonical form. Signer is the key thumbprint (base64url SHA-256).
func SignWorkflow(def WorkflowDef, key ed25519.PrivateKey) (WorkflowDef, error) {
	if len(key) != ed25519.PrivateKeySize {
		return def, fmt.Errorf("vayu: invalid ed25519 signing key")
	}
	pub := key.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	def.Signer = base64.RawURLEncoding.EncodeToString(sum[:])
	b, err := canonicalWorkflowBytes(def)
	if err != nil {
		return def, err
	}
	def.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, b))
	return def, nil
}

// VerifyWorkflowSignature checks def against trusted keys.
func VerifyWorkflowSignature(def WorkflowDef, trusted []ed25519.PublicKey) error {
	if def.Signature == "" {
		return fmt.Errorf("vayu: workflow %q is unsigned", def.Name)
	}
	sig, err := base64.RawURLEncoding.DecodeString(def.Signature)
	if err != nil {
		return fmt.Errorf("vayu: workflow %q signature malformed", def.Name)
	}
	b, err := canonicalWorkflowBytes(def)
	if err != nil {
		return err
	}
	for _, pub := range trusted {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, b, sig) {
			return nil
		}
	}
	return fmt.Errorf("vayu: workflow %q signature not trusted", def.Name)
}

// checkWorkflowAuthority is the load/execute gate for signatures.
func (a *App) checkWorkflowAuthority(def *WorkflowDef) error {
	cfg, ok := a.wfSecurity()
	if !ok || !cfg.RequireSigned {
		return nil
	}
	if err := VerifyWorkflowSignature(*def, cfg.TrustedKeys); err != nil {
		if cfg.Sink != nil {
			_ = cfg.Sink.AppendSecurityEvent(SecurityEvent{
				Time: time.Now(), Kind: "workflow.deny", Subject: def.Name,
				Detail: map[string]string{"reason": "unsigned or untrusted workflow"},
			})
		}
		return err
	}
	return nil
}

// ---- per-node grants ----

func pathUnderRoots(path string, roots []string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	// Resolve symlinks on the deepest existing ancestor so a
	// symlinked dir inside a root cannot escape it.
	resolved := abs
	for {
		if r, err := filepath.EvalSymlinks(resolved); err == nil {
			rest, _ := filepath.Rel(resolved, abs)
			resolved = filepath.Join(r, rest)
			break
		}
		parent := filepath.Dir(resolved)
		if parent == resolved {
			break
		}
		resolved = parent
	}
	for _, root := range roots {
		rabs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		if r, err := filepath.EvalSymlinks(rabs); err == nil {
			rabs = r
		}
		if resolved == rabs || strings.HasPrefix(resolved, rabs+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func hostInList(hostport string, patterns []string) bool {
	return EgressPolicy{AllowedHosts: patterns}.hostAllowed(hostport)
}

// authorizeNode enforces the node's grant against its static config.
// Dynamic values (templated URL) are re-checked in the node itself
// via authorizeNodeEgress.
func (a *App) authorizeNode(n NodeDef) error {
	cfg, ok := a.wfSecurity()
	if !ok || !cfg.grantsEnforced() {
		return nil
	}
	g := cfg.grantFor(n.Name)
	getStr := func(k string) string { s, _ := n.Config[k].(string); return s }
	if n.Credential != "" && !containsStr(g.Credentials, n.Credential) {
		return a.wfDeny(cfg, "", n.Name, "credential "+n.Credential+" not in grant")
	}
	switch n.Type {
	case "file.read", "file.write":
		if p := getStr("path"); p == "" || !pathUnderRoots(p, g.FSRoots) {
			return a.wfDeny(cfg, "", n.Name, "path outside granted fs roots")
		}
	case "sql.query", "sql.exec":
		db := getStr("db")
		if !sqlProfileAllowed(g.SQLProfiles, db, n.Type == "sql.exec") {
			return a.wfDeny(cfg, "", n.Name, "sql profile "+db+" not in grant")
		}
	case "api.httpCall", "http.request":
		if raw := getStr("url"); raw != "" && !strings.Contains(raw, "{{") {
			if err := a.authorizeNodeEgress(n, raw); err != nil {
				return err
			}
		}
	case "email.send":
		host := getStr("host")
		port := getStr("port")
		if port == "" {
			port = "587"
		}
		if host == "" || !hostInList(net.JoinHostPort(host, port), g.EgressHosts) {
			return a.wfDeny(cfg, "", n.Name, "smtp host not in egress grant")
		}
	}
	return nil
}

func sqlProfileAllowed(profiles []string, db string, write bool) bool {
	for _, p := range profiles {
		name, mode, hasMode := strings.Cut(p, ":")
		if name != db {
			continue
		}
		if !hasMode || mode == "write" {
			return true
		}
		if mode == "read" && !write {
			return true
		}
	}
	return false
}

// authorizeNodeEgress checks a (possibly templated) target URL
// against the node's egress grant. No-op when grants not enforced.
func (a *App) authorizeNodeEgress(n NodeDef, rawURL string) error {
	cfg, ok := a.wfSecurity()
	if !ok || !cfg.grantsEnforced() {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return a.wfDeny(cfg, "", n.Name, "egress URL invalid")
	}
	if !hostInList(u.Host, cfg.grantFor(n.Name).EgressHosts) {
		return a.wfDeny(cfg, "", n.Name, "egress host "+u.Host+" not in grant")
	}
	return nil
}

// nodeEgressPolicy returns the egress policy for an http node:
// grant-driven when grants are enforced (node config cannot widen
// it), otherwise the node's explicit allowPrivateAddresses opt-in.
func (a *App) nodeEgressPolicy(n NodeDef) EgressPolicy {
	if cfg, ok := a.wfSecurity(); ok && cfg.grantsEnforced() {
		g := cfg.grantFor(n.Name)
		return EgressPolicy{AllowedHosts: g.EgressHosts, AllowPrivate: g.AllowPrivateEgress, Sink: cfg.Sink}
	}
	allow, _ := n.Config["allowPrivateAddresses"].(bool)
	return EgressPolicy{AllowPrivate: allow}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ---- admin guard ----

// AdminGuardConfig configures AdminAuthGuard / MountAdminWithGuard.
type AdminGuardConfig struct {
	// Role the principal must carry (required by MountAdminWithGuard).
	Role string
	// RequireCSRF demands a double-submit token on mutating methods:
	// header X-CSRF-Token must equal cookie vayu_csrf (constant
	// time), or CSRFValid when set. Default true in
	// MountAdminWithGuard.
	RequireCSRF bool
	CSRFValid   func(c Ctx, token string) bool
	// Audit receives an admin.action event per request; an audit
	// error on a mutating request fails it closed (500).
	Audit SecurityEventSink
	// Principal extracts the caller; default c.Principal().
	Principal func(c Ctx) Principal
}

func isMutating(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
		return false
	}
	return true
}

// AdminAuthGuard is the auth guard for the admin surface: caller
// must be authenticated, carry Role (when set), pass CSRF on
// mutations (when required), and every action is audited. Mount it
// in front of MountAdminWithAuth, or use MountAdminWithGuard.
// (A separate admin listener is integrator/W7 scope.)
func AdminAuthGuard(cfg AdminGuardConfig) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			p := c.Principal()
			if cfg.Principal != nil {
				p = cfg.Principal(c)
			}
			if !p.Authenticated {
				return Err(401, "admin authentication required")
			}
			if cfg.Role != "" && !p.HasRole(cfg.Role) {
				return Err(403, "admin role required")
			}
			if cfg.RequireCSRF && isMutating(c.Method()) {
				token := c.Get("X-CSRF-Token")
				ok := false
				if cfg.CSRFValid != nil {
					ok = token != "" && cfg.CSRFValid(c, token)
				} else if cookie := c.Cookie("vayu_csrf"); cookie != "" && token != "" {
					ok = subtle.ConstantTimeCompare([]byte(token), []byte(cookie)) == 1
				}
				if !ok {
					return Err(403, "admin CSRF check failed")
				}
			}
			if cfg.Audit != nil {
				err := cfg.Audit.AppendSecurityEvent(SecurityEvent{
					Time: time.Now(), Kind: "admin.action", Actor: p.ID,
					Subject: c.Method() + " " + c.Path(),
					Detail:  map[string]string{"remote": c.RemoteIP()},
				})
				if err != nil && isMutating(c.Method()) {
					return Err(500, "admin audit unavailable")
				}
			}
			return next(c)
		}
	}
}
