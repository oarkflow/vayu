package vayu

// ---- Compliance profiles + evidence endpoints ----
var ComplianceProfiles = map[string]Map{
	"business":     {"audit": true, "tls_min": "1.2", "retention_days": 90},
	"professional": {"audit": true, "tls_min": "1.2", "retention_days": 365, "mfa": true},
	"enterprise":   {"audit": true, "tls_min": "1.3", "retention_days": 730, "mfa": true, "sso": true},
	"strict":       {"audit": true, "tls_min": "1.3", "retention_days": 1095, "mfa": true, "encryption_at_rest": true},
	"financial":    {"audit": true, "tls_min": "1.3", "retention_days": 2555, "mfa": true, "pci": true},
	"healthcare":   {"audit": true, "tls_min": "1.3", "retention_days": 2190, "mfa": true, "hipaa": true},
	"government":   {"audit": true, "tls_min": "1.3", "retention_days": 3650, "mfa": true, "fips": true},
}

// MountCompliance mounts /_vayu/compliance, /_vayu/runtime, /_vayu/routes.
func (a *App) MountCompliance(profile string) *App {
	p, ok := ComplianceProfiles[profile]
	if !ok {
		p = ComplianceProfiles["business"]
		profile = "business"
	}
	guard := adminLoopbackMiddleware()
	a.Get("/_vayu/compliance", guard(func(c Ctx) error {
		return c.JSON(Map{"profile": profile, "controls": p, "version": Version})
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
