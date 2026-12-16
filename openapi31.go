package vayu

import "strings"

// OpenAPI31 builds an OpenAPI 3.1 document from registered routes.
func (a *App) OpenAPI31() Map {
	paths := Map{}
	for _, r := range a.Routes() {
		p := r.Pattern
		// :id -> {id}
		parts := strings.Split(p, "/")
		for i, part := range parts {
			if strings.HasPrefix(part, ":") {
				parts[i] = "{" + part[1:] + "}"
			}
			if strings.HasPrefix(part, "*") {
				parts[i] = "{" + part[1:] + "}"
			}
		}
		p = strings.Join(parts, "/")
		if paths[p] == nil {
			paths[p] = Map{}
		}
		paths[p].(Map)[strings.ToLower(r.Method)] = Map{
			"responses": Map{"200": Map{"description": "OK"}},
		}
	}
	return Map{
		"openapi": "3.1.0",
		"info":    Map{"title": a.cfg.AppName, "version": Version},
		"paths":   paths,
	}
}

// MountSwaggerUI mounts /openapi.json + /docs (Swagger UI via CDN,
// zero-dep server side).
func (a *App) MountSwaggerUI() *App {
	a.Get("/openapi.json", func(c Ctx) error { return c.JSON(a.OpenAPI31()) })
	a.Get("/docs", func(c Ctx) error {
		c.Set("Content-Type", "text/html; charset=utf-8")
		return c.SendString(`<!doctype html><html><head><title>API Docs</title>
<link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"></head>
<body><div id="ui"></div><script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>SwaggerUIBundle({url:"/openapi.json",dom_id:"#ui"})</script></body></html>`)
	})
	return a
}
