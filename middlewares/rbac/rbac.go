package rbac

import (
	"fmt"
	"strings"
	"sync"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

// RBAC is an in-memory role-based permission store that implements
// vayu.Authorizer and vayu.RoleChecker.
type RBAC struct {
	mu    sync.RWMutex
	roles map[string][]string
}

// NewRBAC creates an empty in-memory RBAC store.
func NewRBAC() *RBAC { return &RBAC{roles: map[string][]string{}} }

// Define assigns permissions to a role (supports "*" and "resource:*" wildcards).
func (r *RBAC) Define(role string, perms ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roles[role] = perms
}

// Can reports whether role grants perm.
func (r *RBAC) Can(role, perm string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.roles[role] {
		if p == "*" || p == perm {
			return true
		}
		if strings.HasSuffix(p, ":*") && strings.HasPrefix(perm, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

// Authorize implements vayu.Authorizer.
func (r *RBAC) Authorize(req vayu.AuthzRequest) (bool, error) {
	perm := req.Permission
	if perm == "" && req.Resource != "" && req.Action != "" {
		perm = req.Resource + ":" + req.Action
	}
	for _, role := range req.Roles {
		if role != "" && r.Can(role, perm) {
			return true, nil
		}
	}
	return false, nil
}

// Config configures RequirePermission middleware.
type Config struct {
	base.Config
	Authorizer vayu.Authorizer
	LocalsKey  string // default "role"
	Message    string // default "forbidden: missing %s"
	Status     int    // default 403
}

// Option mutates Config.
type Option func(*Config)

func LocalsKey(v string) Option                     { return func(c *Config) { c.LocalsKey = v } }
func Message(v string) Option                       { return func(c *Config) { c.Message = v } }
func Status(v int) Option                           { return func(c *Config) { c.Status = v } }
func Skip(fn func(c vayu.Ctx) bool) Option          { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(vayu.Ctx, error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option              { return func(c *Config) { c.Enabled = &v } }
func WithAuthorizer(a vayu.Authorizer) Option { return func(c *Config) { c.Authorizer = a } }

// RequirePermission enforces perm using the provided vayu.Authorizer, or falls
// back to the server's configured app.Authorizer() when authz is nil.
func RequirePermission(authz vayu.Authorizer, perm string, opts ...Option) vayu.Middleware {
	cfg := Config{LocalsKey: "role", Message: "forbidden: missing %s", Status: 403, Authorizer: authz}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "role"
	}
	if cfg.Message == "" {
		cfg.Message = "forbidden: missing %s"
	}
	if cfg.Status == 0 {
		cfg.Status = 403
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			a := cfg.Authorizer
			if a == nil && c.App() != nil {
				a = c.App().Authorizer()
			}
			if a == nil {
				return cfg.Fail(c, vayu.Err(500, "authorizer is not configured"))
			}
			req := vayu.BuildAuthzRequest(c, perm)
			if len(req.Roles) == 0 {
				if role, _ := c.Locals(cfg.LocalsKey).(string); role != "" {
					req.Roles = []string{role}
				}
			}
			allowed, err := a.Authorize(req)
			if err != nil {
				return cfg.Fail(c, err)
			}
			if !allowed {
				msg := cfg.Message
				if strings.Contains(msg, "%s") {
					msg = fmt.Sprintf(msg, perm)
				}
				return cfg.Fail(c, vayu.Err(cfg.Status, msg))
			}
			return next(c)
		}
	}
}
