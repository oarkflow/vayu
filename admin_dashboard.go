package vayu

// MountAdminDashboard: /admin HTML (routes, health, config, version).
func (a *App) MountAdminDashboard() *App {
	a.Get("/admin", adminLoopbackMiddleware()(func(c Ctx) error {
		c.Set("Content-Type", "text/html; charset=utf-8")
		return c.SendString(`<!doctype html><html><head><title>Vayu Admin</title></head>
<body><h1>Vayu Admin</h1><p>Version ` + Version + `</p>
<ul><li><a href="/_vayu/routes">Routes</a></li>
<li><a href="/_vayu/compliance">Compliance</a></li>
<li><a href="/metrics">Metrics</a></li>
<li><a href="/openapi.json">OpenAPI</a></li>
<li><a href="/docs">API Docs</a></li></ul></body></html>`)
	}))
	return a
}
