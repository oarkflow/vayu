package vayu

import (
	"bytes"
	"context"
	"fmt"
	"github.com/sujit/vayu/json"
	"io"
	"net/http"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 30 * time.Second}

// HTTPCall performs an outbound API call (api.httpCall node backend).
func HTTPCall(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), url, rdr)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return resp.StatusCode, data, err
}

func httpCallFull(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, []byte, http.Header, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), url, rdr)
	if err != nil {
		return 0, nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return resp.StatusCode, data, resp.Header, err
}

// OpenAPI generates an OpenAPI 3.1 document from registered routes.
func (a *App) OpenAPI(title, version string) Map {
	paths := Map{}
	for _, rt := range a.router.all {
		p := openAPIPath(rt.Pattern)
		item, _ := paths[p].(Map)
		if item == nil {
			item = Map{}
			paths[p] = item
		}
		op := Map{
			"summary":   rt.Name,
			"responses": Map{"200": Map{"description": "OK"}},
		}
		if op["summary"] == "" {
			op["summary"] = rt.Method + " " + rt.Pattern
		}
		// Standard OpenAPI methods are lowercase keys; extension methods
		// (QUERY, EXCHANGE, ...) go under x- keys so the doc stays valid.
		switch rt.Method {
		case "GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE":
			item[strings.ToLower(rt.Method)] = op
		default:
			item["x-"+strings.ToLower(rt.Method)] = op
		}
	}
	return Map{
		"openapi": "3.1.0",
		"info":    Map{"title": title, "version": version},
		"paths":   paths,
	}
}

func openAPIPath(pattern string) string {
	segs := splitPath(pattern)
	for i, s := range segs {
		kind, name, _ := parseSegment(s)
		if kind != "static" {
			segs[i] = "{" + name + "}"
		}
	}
	return "/" + strings.Join(segs, "/")
}

// MountOpenAPI serves the OpenAPI document at path.
func (a *App) MountOpenAPI(path, title, version string) {
	a.Get(path, func(c Ctx) error { return c.JSON(a.OpenAPI(title, version)) })
}

// MountAdmin mounts the management API under prefix:
//
//	GET  {prefix}/workflows    loaded JSON workflows
//	POST {prefix}/workflows    load a JSON workflow (body)
//	GET  {prefix}/executions   recent executions with traces
//	GET  {prefix}/routes       registered routes
//	GET  {prefix}/methods      method registry with semantics
//	GET  {prefix}/healthz      health check
//
// Protect it with auth middleware in production.
func (a *App) MountAdmin(prefix string, mw ...Middleware) {
	prefix = "/" + strings.Trim(prefix, "/")
	g := a.Group(prefix, mw...)
	g.Get("/healthz", func(c Ctx) error { return c.JSON(Map{"status": "ok"}) })
	g.Get("/ui", editorHandler)
	g.Get("/workflows", func(c Ctx) error { return c.JSON(a.Workflows()) })
	g.Post("/workflows", func(c Ctx) error {
		def, err := a.LoadWorkflowJSON(c.Body())
		if err != nil {
			return Err(400, err.Error())
		}
		c.Status(201)
		return c.JSON(Map{"loaded": def.Name})
	})
	g.Post("/workflows/:name/run", func(c Ctx) error {
		name := c.Params("name")
		for _, def := range a.Workflows() {
			if def.Name == name {
				runCtx := newCtx(a)
				runCtx.method = "POST"
				runCtx.path = "/workflows/" + name + "/run"
				runCtx.body = c.Body()
				runCtx.headers["content-type"] = []string{"application/json"}
				err := a.executeWorkflowDef(runCtx, def)
				execs := a.Executions()
				var last *Execution
				if len(execs) > 0 {
					last = execs[len(execs)-1]
				}
				if err != nil {
					c.Status(500)
					return c.JSON(Map{"error": err.Error(), "execution": last})
				}
				return c.JSON(Map{"status": "succeeded", "execution": last,
					"vars": runCtx.vars, "outputs": runCtx.outputs})
			}
		}
		return Err(404, "workflow not found")
	})
	g.Get("/executions", func(c Ctx) error { return c.JSON(a.Executions()) })
	a.mountAdminExt(g)
	g.Get("/routes", func(c Ctx) error {
		var out []Map
		for _, rt := range a.router.all {
			out = append(out, Map{"method": rt.Method, "pattern": rt.Pattern,
				"name": rt.Name, "host": rt.Host})
		}
		return c.JSON(out)
	})
	g.Get("/methods", func(c Ctx) error {
		var out []Map
		for _, m := range a.Methods() {
			out = append(out, Map{"name": m.Name, "safe": m.Safe,
				"idempotent": m.Idempotent, "cacheable": m.Cacheable})
		}
		return c.JSON(out)
	})
}

// Health registers a simple health endpoint.
func (a *App) Health(path string) {
	a.Get(path, func(c Ctx) error {
		return c.JSON(Map{"status": "ok", "app": a.cfg.AppName})
	})
}

var _ = json.Marshal
var _ = fmt.Sprint
