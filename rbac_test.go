package vayu

import (
	"net/http/httptest"
	"testing"
)

type stubRoleChecker struct {
	perms map[string]string
}

func (s stubRoleChecker) Can(role, perm string) bool {
	return s.perms[role] == perm || s.perms[role] == "*"
}

func TestAuthorizerInterchangeable(t *testing.T) {
	app := New(Config{
		Authorizer: RoleAuthorizer(stubRoleChecker{
			perms: map[string]string{"viewer": "invoices:read", "admin": "*"},
		}),
	})

	app.Use(func(next Handler) Handler {
		return func(c Ctx) error {
			c.Locals("role", "viewer")
			return next(c)
		}
	})

	app.Get("/invoices", func(c Ctx) error {
		if err := app.Authorize(c, "invoices:write"); err != nil {
			return err
		}
		return c.JSON(Map{"ok": true})
	})

	// Viewer cannot write
	resp := app.Test(httptest.NewRequest("GET", "/invoices", nil))
	if resp.Status != 403 {
		t.Fatalf("expected 403 for viewer, got %d", resp.Status)
	}

	// Swap authorizer dynamically on the server
	app.SetAuthorizer(AuthorizerFunc(func(req AuthzRequest) (bool, error) {
		return req.Action == "write" && req.Resource == "invoices", nil
	}))
	resp = app.Test(httptest.NewRequest("GET", "/invoices", nil))
	if resp.Status != 200 {
		t.Fatalf("expected 200 after swapping authorizer, got %d", resp.Status)
	}
}
