package vayu

import (
	"fmt"
	"strings"
)

// AuthzRequest describes an authorization check against an interchangeable
// Authorizer (RBAC, ABAC, ReBAC, or external engine such as github.com/oarkflow/authz).
type AuthzRequest struct {
	Ctx        Ctx
	Subject    string
	Roles      []string
	Tenant     string
	Action     string
	Resource   string
	Permission string
	Attrs      map[string]any
}

// Authorizer is the interchangeable RBAC/authorization interface for a Vayu server.
// Any authorization backend (in-memory RBAC, github.com/oarkflow/authz, Casbin,
// OPA, or a custom database check) can be plugged into App via Config.Authorizer
// or app.SetAuthorizer(...).
type Authorizer interface {
	Authorize(req AuthzRequest) (bool, error)
}

// AuthorizerFunc adapts a function to the Authorizer interface.
type AuthorizerFunc func(req AuthzRequest) (bool, error)

// Authorize implements Authorizer.
func (fn AuthorizerFunc) Authorize(req AuthzRequest) (bool, error) {
	return fn(req)
}

// RoleChecker is implemented by lightweight role-permission stores (such as
// middlewares/rbac.RBAC) that evaluate Can(role, perm).
type RoleChecker interface {
	Can(role, perm string) bool
}

// RoleAuthorizer wraps any RoleChecker as a vayu.Authorizer.
func RoleAuthorizer(checker RoleChecker, localsKey ...string) Authorizer {
	key := "role"
	if len(localsKey) > 0 && localsKey[0] != "" {
		key = localsKey[0]
	}
	return AuthorizerFunc(func(req AuthzRequest) (bool, error) {
		if checker == nil {
			return false, nil
		}
		perm := req.Permission
		if perm == "" && req.Resource != "" && req.Action != "" {
			perm = req.Resource + ":" + req.Action
		}
		for _, r := range req.Roles {
			if r != "" && checker.Can(r, perm) {
				return true, nil
			}
		}
		if req.Ctx != nil {
			if r, _ := req.Ctx.Locals(key).(string); r != "" && checker.Can(r, perm) {
				return true, nil
			}
		}
		return false, nil
	})
}

type authorizerHolder struct {
	authz Authorizer
}

// SetAuthorizer configures the server's interchangeable RBAC/authorization engine.
func (a *App) SetAuthorizer(authz Authorizer) *App {
	if a == nil {
		return nil
	}
	a.authorizer.Store(&authorizerHolder{authz: authz})
	return a
}

// Authorizer returns the currently configured Authorizer, or nil if none is set.
func (a *App) Authorizer() Authorizer {
	if a == nil {
		return nil
	}
	if h := a.authorizer.Load(); h != nil {
		return h.authz
	}
	return nil
}

// Can checks whether the current request context is authorized for perm
// using the server's configured Authorizer.
func (a *App) Can(c Ctx, perm string, resource ...string) bool {
	return a.Authorize(c, perm, resource...) == nil
}

// Authorize checks perm against the server's configured Authorizer and returns
// a structured 403 permission error when denied (or 500 if no Authorizer is set).
func (a *App) Authorize(c Ctx, perm string, resource ...string) error {
	authz := a.Authorizer()
	if authz == nil {
		return Err(500, "authorizer is not configured")
	}
	ok, err := authz.Authorize(BuildAuthzRequest(c, perm, resource...))
	if err != nil {
		return err
	}
	if !ok {
		return Err(403, fmt.Sprintf("forbidden: missing %s", perm))
	}
	return nil
}

// BuildAuthzRequest constructs an AuthzRequest from a request Ctx and permission
// string (e.g. "invoices:read" -> Resource="invoices", Action="read").
func BuildAuthzRequest(c Ctx, perm string, resource ...string) AuthzRequest {
	req := AuthzRequest{
		Ctx:        c,
		Permission: perm,
	}
	if len(resource) > 0 && resource[0] != "" {
		req.Resource = resource[0]
		req.Action = perm
	} else if idx := strings.IndexByte(perm, ':'); idx > 0 {
		req.Resource = perm[:idx]
		req.Action = perm[idx+1:]
	} else {
		req.Action = perm
	}
	if c == nil {
		return req
	}
	if req.Resource == "" {
		req.Resource = c.Path()
	}
	if p := c.Principal(); p.ID != "" {
		req.Subject = p.ID
	} else if uid, _ := c.Locals("user_id").(string); uid != "" {
		req.Subject = uid
	} else if owner, _ := c.Locals("api_owner").(string); owner != "" {
		req.Subject = owner
	}
	if t, _ := c.Locals("tenant").(string); t != "" {
		req.Tenant = t
	}
	if r, _ := c.Locals("role").(string); r != "" {
		req.Roles = append(req.Roles, r)
	}
	if rs, ok := c.Locals("roles").([]string); ok {
		req.Roles = append(req.Roles, rs...)
	}
	if claims, ok := c.Locals("claims").(Map); ok {
		if req.Subject == "" {
			if sub, _ := claims["sub"].(string); sub != "" {
				req.Subject = sub
			}
		}
		if len(req.Roles) == 0 {
			if r, _ := claims["role"].(string); r != "" {
				req.Roles = append(req.Roles, r)
			}
			if rs, ok := claims["roles"].([]string); ok {
				req.Roles = append(req.Roles, rs...)
			} else if rsAny, ok := claims["roles"].([]any); ok {
				for _, item := range rsAny {
					if s, ok := item.(string); ok && s != "" {
						req.Roles = append(req.Roles, s)
					}
				}
			}
		}
		if req.Tenant == "" {
			if t, _ := claims["tenant"].(string); t != "" {
				req.Tenant = t
			}
		}
	}
	return req
}
