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

// MountSwaggerUI mounts /openapi.json + /docs.
// Internal surfaces: loopback-or-auth by default. The docs page is
// fully self-contained (no CDN script/style, so no third-party
// supply-chain or SRI pinning to maintain): it fetches the
// same-origin /openapi.json and renders it as text.
func (a *App) MountSwaggerUI(opts ...InternalSurfaceOption) *App {
	guard := InternalSurfaceGuard(a, "swagger", opts...)
	a.Get("/openapi.json", guard(func(c Ctx) error { return c.JSON(a.OpenAPI31()) }))
	a.Get("/docs", guard(func(c Ctx) error {
		c.Set("Content-Type", "text/html; charset=utf-8")
		c.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; style-src 'unsafe-inline'")
		return c.SendString(swaggerDocsPage)
	}))
	return a
}

const swaggerDocsPage = `<!doctype html><html><head><meta charset="utf-8"><title>API Docs</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem}pre{background:#111;color:#eee;padding:1rem;overflow:auto}</style>
</head><body><h1>API Docs</h1><p>OpenAPI document: <a href="/openapi.json">/openapi.json</a></p>
<pre id="ui">loading…</pre>
<script>
fetch("/openapi.json").then(function(r){return r.json()}).then(function(doc){
  var lines=[doc.openapi+" — "+(doc.info?doc.info.title:"")+" "+(doc.info?doc.info.version:""),""];
  Object.keys(doc.paths||{}).sort().forEach(function(p){
    Object.keys(doc.paths[p]).sort().forEach(function(m){lines.push(m.toUpperCase()+" "+p)});
  });
  lines.push("",JSON.stringify(doc,null,2));
  document.getElementById("ui").textContent=lines.join("\n");
}).catch(function(e){document.getElementById("ui").textContent="failed to load /openapi.json: "+e});
</script></body></html>`
