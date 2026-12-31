package vayu

import "fmt"

// ---- Compliance profile targets + evidence endpoints ----
//
// These profiles are SELF-DECLARED TARGETS, not enforced controls and
// not certifications. Mounting one does not make an app PCI/HIPAA/FIPS
// compliant. The endpoint reports the target beside the app's actual
// SecurityReport so an auditor can see the gap. (Pre-v7.3.0 this
// endpoint reported the target as if it were fact; that was false
// assurance and is removed.)
var ComplianceProfiles = map[string]Map{
	"business":     {"audit": true, "tls_min": "1.2", "retention_days": 90},
	"professional": {"audit": true, "tls_min": "1.2", "retention_days": 365, "mfa": true},
	"enterprise":   {"audit": true, "tls_min": "1.3", "retention_days": 730, "mfa": true, "sso": true},
	"strict":       {"audit": true, "tls_min": "1.3", "retention_days": 1095, "mfa": true, "encryption_at_rest": true},
	"financial":    {"audit": true, "tls_min": "1.3", "retention_days": 2555, "mfa": true},
	"healthcare":   {"audit": true, "tls_min": "1.3", "retention_days": 2190, "mfa": true},
	"government":   {"audit": true, "tls_min": "1.3", "retention_days": 3650, "mfa": true},
}

// MountCompliance mounts /_vayu/compliance, /_vayu/runtime, /_vayu/routes
// (loopback-only). Unknown profile panics: silently falling back to a
// weaker profile is exactly the failure this endpoint exists to expose.
func (a *App) MountCompliance(profile string) *App {
	p, ok := ComplianceProfiles[profile]
	if !ok {
		panic(fmt.Sprintf("vayu: unknown compliance profile %q", profile))
	}
	guard := adminLoopbackMiddleware()
	a.Get("/_vayu/compliance", guard(func(c Ctx) error {
		return c.JSON(Map{
			"profile":       profile,
			"target":        p,
			"enforced":      false,
			"certification": "none - self-declared target, not audited",
			"actual":        a.SecurityReport(),
			"version":       Version,
		})
	}))
	a.Get("/_vayu/runtime", guard(func(c Ctx) error {
		return c.JSON(Map{"version": Version, "app": a.cfg.AppName})
	}))
	a.Get("/_vayu/routes", guard(func(c Ctx) error {
		var routes []Map
		for _, r := range a.Routes() {
			routes = append(routes, Map{"method": r.Method, "path": r.Pattern})
		}
		return c.JSON(Map{"routes": routes})
	}))
	return a
}
