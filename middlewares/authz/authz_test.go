package authz

import (
	"context"
	"net/http/httptest"
	"testing"

	oa "github.com/oarkflow/authz"
	"github.com/oarkflow/authz/pkg/stores"
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/rbac"
)

func TestAuthzAuthorizerAndInterchangeability(t *testing.T) {
	ctx := context.Background()
	engine := oa.NewEngine(
		stores.NewMemoryPolicyStore(),
		stores.NewMemoryRoleStore(),
		stores.NewMemoryACLStore(),
		stores.NewMemoryAuditStore(),
		oa.WithRoleMembershipStore(stores.NewMemoryRoleMembershipStore()),
	)
	if err := engine.CreateRole(ctx, &oa.Role{
		ID:       "admin",
		TenantID: "acme",
		Name:     "admin",
		Permissions: []oa.Permission{
			{Action: "read", Resource: "invoices:*"},
			{Action: "write", Resource: "invoices:*"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := engine.CreateRole(ctx, &oa.Role{
		ID:       "viewer",
		TenantID: "acme",
		Name:     "viewer",
		Permissions: []oa.Permission{
			{Action: "read", Resource: "invoices:*"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	authzAdapter := New(engine, WithDefaultTenant("acme"))

	app := vayu.New(vayu.Config{Authorizer: authzAdapter})
	app.Post("/invoices", rbac.RequirePermission(nil, "invoices:write")(func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"created": true})
	}))

	// viewer -> 403
	reqViewer := httptest.NewRequest("POST", "/invoices", nil)
	appViewer := vayu.New(vayu.Config{Authorizer: authzAdapter})
	appViewer.Use(func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			c.Locals("role", "viewer")
			c.Locals("tenant", "acme")
			return next(c)
		}
	})
	appViewer.Post("/invoices", rbac.RequirePermission(nil, "invoices:write")(func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"created": true})
	}))
	if resp := appViewer.Test(reqViewer); resp.Status != 403 {
		t.Fatalf("expected 403 for viewer, got %d (%s)", resp.Status, resp.String())
	}

	// admin -> 200
	appAdmin := vayu.New(vayu.Config{Authorizer: authzAdapter})
	appAdmin.Use(func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			c.Locals("role", "admin")
			c.Locals("tenant", "acme")
			return next(c)
		}
	})
	appAdmin.Post("/invoices", rbac.RequirePermission(nil, "invoices:write")(func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"created": true})
	}))
	if resp := appAdmin.Test(httptest.NewRequest("POST", "/invoices", nil)); resp.Status != 200 {
		t.Fatalf("expected 200 for admin, got %d (%s)", resp.Status, resp.String())
	}

	// Interchangeability: swap to in-memory rbac.RBAC on the same app without changing routes
	memRBAC := rbac.NewRBAC()
	memRBAC.Define("viewer", "invoices:write")
	appViewer.SetAuthorizer(memRBAC)
	if resp := appViewer.Test(httptest.NewRequest("POST", "/invoices", nil)); resp.Status != 200 {
		t.Fatalf("expected 200 after swapping authorizer to memRBAC, got %d (%s)", resp.Status, resp.String())
	}
}
