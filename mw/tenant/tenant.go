// Package tenant binds a request to a tenant taken only from an
// authenticated identity (principal claim, verified JWT/API-key claims
// in Locals, or a capability). Client-supplied X-Tenant-ID headers and
// ?tenant= query parameters are ignored unless the operator explicitly
// opts into the insecure mode (AllowInsecureHeader) — a header any
// client can set is not an identity.
package tenant

import (
	"strings"

	"github.com/oarkflow/vayu"
)

type Config struct {
	// Claim is the claim name carrying the tenant in the authenticated
	// principal / verified claims (default "tenant"; "tid" also tried).
	Claim string
	// ClaimsLocalsKey is where auth middleware stored verified claims
	// (default "claims").
	ClaimsLocalsKey string
	LocalsKey       string // default "tenant"
	Required        bool
	// AllowInsecureHeader trusts Header/Query from the client. Only for
	// deployments where a trusted proxy strips and re-sets them.
	AllowInsecureHeader bool
	Header              string // only used with AllowInsecureHeader
	Query               string // only used with AllowInsecureHeader
	Skip                func(c vayu.Ctx) bool
	Enabled             *bool
}

type Option func(*Config)

func Claim(v string) Option           { return func(c *Config) { c.Claim = v } }
func ClaimsLocalsKey(v string) Option { return func(c *Config) { c.ClaimsLocalsKey = v } }
func LocalsKey(v string) Option       { return func(c *Config) { c.LocalsKey = v } }
func Required(req bool) Option        { return func(c *Config) { c.Required = req } }
func Enabled(v bool) Option           { return func(c *Config) { c.Enabled = &v } }
func Skip(fn func(c vayu.Ctx) bool) Option {
	return func(c *Config) { c.Skip = fn }
}

// AllowInsecureHeader explicitly opts into trusting client-supplied
// tenant header/query values. Insecure unless a trusted proxy owns them.
func AllowInsecureHeader(v bool) Option {
	return func(c *Config) { c.AllowInsecureHeader = v }
}

// Header sets the header read in insecure mode only; it has no effect
// on the authenticated binding.
func Header(h string) Option { return func(c *Config) { c.Header = h } }

// Query sets the query param read in insecure mode only.
func Query(q string) Option { return func(c *Config) { c.Query = q } }

func claimString(claims map[string]any, names ...string) string {
	for _, n := range names {
		if v, ok := claims[n].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// authenticatedTenant extracts the tenant from verified identity only.
func (cfg Config) authenticatedTenant(c vayu.Ctx) string {
	if p := c.Principal(); p.Authenticated && p.Claims != nil {
		if id := claimString(p.Claims, cfg.Claim, "tid", "tenant_id"); id != "" {
			return id
		}
	}
	switch claims := c.Locals(cfg.ClaimsLocalsKey).(type) {
	case vayu.Map:
		if id := claimString(claims, cfg.Claim, "tid", "tenant_id"); id != "" {
			return id
		}
	case map[string]any:
		if id := claimString(claims, cfg.Claim, "tid", "tenant_id"); id != "" {
			return id
		}
	}
	// Capability binding, if cap middleware stored verified claims.
	if cc, ok := c.Locals("cap_claims").(vayu.CapClaims); ok && cc.Tenant != "" {
		return cc.Tenant
	}
	if cc, ok := c.Locals("cap_claims").(*vayu.CapClaims); ok && cc != nil && cc.Tenant != "" {
		return cc.Tenant
	}
	return ""
}

// New binds the authenticated tenant into c.Locals("tenant", id) and
// the principal claims. Spoofed headers/query values are ignored.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{
		Claim:           "tenant",
		ClaimsLocalsKey: "claims",
		Header:          "X-Tenant-ID",
		Query:           "tenant",
		LocalsKey:       "tenant",
	}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Claim == "" {
		cfg.Claim = "tenant"
	}
	if cfg.ClaimsLocalsKey == "" {
		cfg.ClaimsLocalsKey = "claims"
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "tenant"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			id := cfg.authenticatedTenant(c)
			if id == "" && cfg.AllowInsecureHeader {
				if cfg.Header != "" {
					id = strings.TrimSpace(c.Get(cfg.Header))
				}
				if id == "" && cfg.Query != "" {
					id = strings.TrimSpace(c.Query(cfg.Query))
				}
			}
			if id == "" && cfg.Required {
				return vayu.Err(401, "authenticated tenant required")
			}
			if id != "" {
				c.Locals(cfg.LocalsKey, id)
			}
			return next(c)
		}
	}
}
