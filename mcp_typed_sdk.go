package vayu

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/oarkflow/vayu/json"
)

// ---- Typed routes (generics) ----

// GetT registers a typed GET handler: request bound from query,
// response JSON-encoded. Schema auto-registered for OpenAPI/MCP/SDK.
func GetT[Req, Res any](app *App, path string, fn func(c Ctx, req Req) (Res, error)) *Route {
	app.registerSchema(path, new(Req), new(Res))
	return app.Get(path, func(c Ctx) error {
		var req Req
		_ = c.BindQuery(&req)
		res, err := fn(c, req)
		if err != nil {
			return err
		}
		return c.JSON(res)
	})
}

// PostT registers a typed POST handler: request bound from JSON body.
func PostT[Req, Res any](app *App, path string, fn func(c Ctx, req Req) (Res, error)) *Route {
	app.registerSchema(path, new(Req), new(Res))
	return app.Post(path, func(c Ctx) error {
		var req Req
		if err := c.Bind(&req); err != nil {
			return err
		}
		if err := Validate(&req); err != nil {
			return err
		}
		res, err := fn(c, req)
		if err != nil {
			return err
		}
		return c.JSON(res)
	})
}

type routeSchema struct {
	Path     string
	Request  Map
	Response Map
}

func (a *App) registerSchema(path string, req, res any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.schemas == nil {
		a.schemas = map[string]routeSchema{}
	}
	a.schemas[path] = routeSchema{path, JSONSchemaFor(req), JSONSchemaFor(res)}
}

// Schemas returns registered typed-route schemas.
func (a *App) Schemas() map[string]routeSchema {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]routeSchema{}
	for k, v := range a.schemas {
		out[k] = v
	}
	return out
}

// ---- Self-describing manifest ----

// MountManifest serves /.well-known/vayu (discovery for tools/agents).
// Internal surface: loopback-or-auth by default; it enumerates every
// route, workflow, plugin and schema.
func (a *App) MountManifest(opts ...InternalSurfaceOption) *App {
	guard := InternalSurfaceGuard(a, "manifest", opts...)
	a.Get("/.well-known/vayu", guard(func(c Ctx) error {
		routes := []Map{}
		for _, rt := range a.Routes() {
			routes = append(routes, Map{"method": rt.Method, "path": rt.Pattern, "name": rt.Name})
		}
		workflows := []string{}
		for _, w := range a.Workflows() {
			workflows = append(workflows, w.Name)
		}
		return c.JSONMap(Map{
			"name": a.cfg.AppName, "server": "vayu", "version": Version,
			"routes": routes, "workflows": workflows,
			"plugins": a.Plugins(), "schemas": a.Schemas(),
			"protocols": []string{"http/1.1", "http/2", "http/3", "websocket", "sse"},
			"mcp":       "/mcp", "openapi": "/openapi.json", "health": "/healthz",
		})
	}))
	return a
}

// ---- MCP server (Model Context Protocol, JSON-RPC over HTTP) ----

// MCPConfig governs MountMCPWithConfig (Kavach): tools are an
// explicit allowlist, the caller identity propagates into the
// invoked route (never an anonymous superuser), and invocation can
// require a capability check.
type MCPConfig struct {
	// AllowedTools is the tool allowlist (names as in tools/list,
	// e.g. "get_items"). Nil/empty denies every tool (fail closed).
	AllowedTools []string
	// RequireAuth refuses tools/list and tools/call for
	// unauthenticated callers (principal from auth middleware).
	RequireAuth bool
	// RequireCap refuses invocation when no capability is present
	// in ctx locals "kavach.cap" and no CapCheck is configured.
	RequireCap bool
	// CapCheck, when set, authorizes each invocation. Integrator:
	// wire to Cap.Check once caps land; until then a ctx local
	// "kavach.cap" implementing Check(action, resource string) error
	// is honoured automatically.
	CapCheck func(c Ctx, tool string) error
	// Sink receives mcp.deny events.
	Sink SecurityEventSink
}

type capChecker interface {
	Check(action, resource string) error
}

func (cfg MCPConfig) toolAllowed(name string) bool {
	for _, t := range cfg.AllowedTools {
		if t == name {
			return true
		}
	}
	return false
}

func mcpToolName(rt *Route) string {
	name := strings.ToLower(rt.Method) + "_" +
		strings.Trim(strings.ReplaceAll(rt.Pattern, "/", "_"), "_")
	if name == strings.ToLower(rt.Method)+"_" {
		name += "root"
	}
	return name
}

// MountMCP exposes routes as MCP tools at path (default /mcp).
// Methods: initialize, tools/list, tools/call, ping.
// Legacy form: every route is a tool. Prefer MountMCPWithConfig
// with an allowlist; caller identity propagates either way.
func (a *App) MountMCP(path string) *App {
	return a.mountMCP(path, nil)
}

// MountMCPWithConfig exposes only allowlisted routes as MCP tools.
func (a *App) MountMCPWithConfig(path string, cfg MCPConfig) *App {
	return a.mountMCP(path, &cfg)
}

func (a *App) mountMCP(path string, cfg *MCPConfig) *App {
	if path == "" {
		path = "/mcp"
	}
	a.Post(path, func(c Ctx) error {
		var rpc struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := c.BindJSON(&rpc); err != nil {
			return Err(400, "invalid JSON-RPC")
		}
		reply := func(result any) error {
			return c.JSONMap(Map{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
		}
		switch rpc.Method {
		case "initialize":
			return reply(Map{
				"protocolVersion": "2024-11-05",
				"serverInfo":      Map{"name": "vayu", "version": Version},
				"capabilities":    Map{"tools": Map{}},
			})
		case "ping":
			return reply(Map{})
		case "tools/list":
			if cfg != nil && cfg.RequireAuth && !c.Principal().Authenticated {
				return Err(401, "mcp authentication required")
			}
			tools := []Map{}
			for _, rt := range a.Routes() {
				if strings.HasPrefix(rt.Pattern, "/mcp") || strings.HasPrefix(rt.Pattern, "/.well-known") {
					continue
				}
				name := mcpToolName(rt)
				if cfg != nil && !cfg.toolAllowed(name) {
					continue
				}
				tool := Map{
					"name":        name,
					"description": rt.Method + " " + rt.Pattern,
					"inputSchema": Map{"type": "object", "properties": Map{}},
				}
				if s, ok := a.Schemas()[rt.Pattern]; ok {
					tool["inputSchema"] = s.Request
				}
				tools = append(tools, tool)
			}
			return reply(Map{"tools": tools})
		case "tools/call":
			var params struct {
				Name      string `json:"name"`
				Arguments Map    `json:"arguments"`
			}
			_ = json.Unmarshal(rpc.Params, &params)
			if cfg != nil {
				if err := a.authorizeMCPCall(c, *cfg, params.Name); err != nil {
					return reply(Map{
						"content": []Map{{"type": "text", "text": err.Error()}},
						"isError": true,
					})
				}
			}
			for _, rt := range a.Routes() {
				name := mcpToolName(rt)
				if name == params.Name {
					body, _ := json.Marshal(params.Arguments)
					req, _ := http.NewRequest(rt.Method, rt.Pattern, bytes.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					// Caller identity propagates: principal, auth
					// headers, remote IP, and cap local — the route
					// runs as the caller, never anonymous superuser.
					for _, h := range []string{"Authorization", "Cookie"} {
						if v := c.Get(h); v != "" {
							req.Header.Set(h, v)
						}
					}
					resp := a.testAs(req, c)
					return reply(Map{
						"content": []Map{{"type": "text", "text": resp.String()}},
						"isError": resp.Status >= 400,
					})
				}
			}
			return reply(Map{
				"content": []Map{{"type": "text", "text": "unknown tool: " + params.Name}},
				"isError": true,
			})
		}
		return c.JSONMap(Map{
			"jsonrpc": "2.0", "id": rpc.ID,
			"error": Map{"code": -32601, "message": "method not found"},
		})
	})
	return a
}

func (a *App) authorizeMCPCall(c Ctx, cfg MCPConfig, tool string) error {
	deny := func(reason string) error {
		if cfg.Sink != nil {
			_ = cfg.Sink.AppendSecurityEvent(SecurityEvent{
				Kind: "mcp.deny", Actor: c.Principal().ID, Subject: tool,
				Detail: map[string]string{"reason": reason},
			})
		}
		return Err(403, "mcp tool denied: "+reason)
	}
	if !cfg.toolAllowed(tool) {
		return deny("tool not in allowlist")
	}
	if cfg.RequireAuth && !c.Principal().Authenticated {
		return deny("authentication required")
	}
	if cfg.CapCheck != nil {
		if err := cfg.CapCheck(c, tool); err != nil {
			return deny(err.Error())
		}
		return nil
	}
	if capv := c.Cap("mcp.call"); capv.Valid() {
		cl := capv.Claims()
		if err := capv.Consume("mcp.call", tool, cl.Tenant, 0, 0); err != nil {
			return deny(err.Error())
		}
		return nil
	}
	if capv, ok := c.Locals("kavach.cap").(capChecker); ok && capv != nil {
		if err := capv.Check("mcp.call", tool); err != nil {
			return deny(err.Error())
		}
		return nil
	}
	if cfg.RequireCap {
		return deny("capability required")
	}
	return nil
}

// testAs dispatches req in-process carrying the caller's identity.
func (a *App) testAs(req *http.Request, caller Ctx) *TestResponse {
	cc := getCtx(a)
	cc.method = req.Method
	cc.path = req.URL.Path
	cc.rawQuery = req.URL.RawQuery
	cc.host = req.Host
	cc.remoteIP = caller.RemoteIP()
	cc.principal = caller.Principal()
	if capv := caller.Locals("kavach.cap"); capv != nil {
		cc.Locals("kavach.cap", capv)
	}
	if capv := caller.Ext(CapExtKey); capv != nil {
		cc.SetExt(CapExtKey, capv)
	}
	for k, vs := range req.Header {
		key := strings.ToLower(k)
		if !cc.setCommonHeader(key, vs[0]) {
			cc.headers[key] = append([]string{}, vs...)
		}
	}
	if req.Body != nil {
		cc.body, _ = io.ReadAll(req.Body)
	}
	a.dispatch(cc)
	resp := &TestResponse{Status: cc.status, Headers: map[string][]string{},
		Body: append([]byte{}, cc.ResponseBody()...)}
	if cc.contentType != "" {
		resp.Headers["Content-Type"] = []string{cc.contentType}
	}
	for k, vs := range cc.respHeader {
		if len(vs) > 0 {
			resp.Headers[k] = append([]string{}, vs...)
		}
	}
	putCtx(cc)
	return resp
}

// ---- Client SDK generation (TypeScript) ----

// GenerateTypeScriptSDK returns a typed fetch client for all routes.
func (a *App) GenerateTypeScriptSDK(baseURL string) string {
	var b strings.Builder
	b.WriteString("// Generated by Vayu — do not edit.\n")
	fmt.Fprintf(&b, "const BASE = %q;\n\n", baseURL)
	b.WriteString("async function call(method: string, path: string, body?: unknown) {\n")
	b.WriteString("  const res = await fetch(BASE + path, { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });\n")
	b.WriteString("  if (!res.ok) throw new Error(await res.text());\n  return res.json();\n}\n\n")
	b.WriteString("export const api = {\n")
	for _, rt := range a.Routes() {
		name := strings.ToLower(rt.Method) +
			strings.ReplaceAll(strings.Trim(rt.Pattern, "/"), "/", "_")
		name = strings.ReplaceAll(name, ":", "")
		if name == strings.ToLower(rt.Method) {
			name += "Root"
		}
		path := rt.Pattern
		// :id -> ${id}
		for _, seg := range strings.Split(path, "/") {
			if strings.HasPrefix(seg, ":") {
				path = strings.Replace(path, seg, "${"+seg[1:]+"}", 1)
			}
		}
		params := ""
		for _, seg := range strings.Split(rt.Pattern, "/") {
			if strings.HasPrefix(seg, ":") {
				params += seg[1:] + ": string, "
			}
		}
		fmt.Fprintf(&b, "  %s: (%sbody?: unknown) => call(%q, `%s`, body),\n",
			name, params, rt.Method, path)
	}
	b.WriteString("};\n")
	return b.String()
}

// ---- OTLP exporter (traces, HTTP/JSON) ----

// OTLPExporter sends spans to an OpenTelemetry collector.
type OTLPExporter struct {
	Endpoint string // e.g. http://localhost:4318/v1/traces
	Service  string
	Client   *http.Client
	// Egress overrides the default policy (bound to the endpoint
	// host; loopback/private only when literally configured).
	Egress *EgressPolicy
}

func (e *OTLPExporter) Export(spans []TraceSpan) {
	if e.Client == nil {
		p := policyForConfiguredURL(e.Endpoint)
		if e.Egress != nil {
			p = *e.Egress
		}
		e.Client = p.HTTPClient()
		e.Client.Timeout = 5 * time.Second
	}
	otlpSpans := []Map{}
	for _, s := range spans {
		otlpSpans = append(otlpSpans, Map{
			"traceId": s.TraceID, "spanId": s.SpanID, "parentSpanId": s.ParentID,
			"name":              s.Name,
			"startTimeUnixNano": fmt.Sprint(s.Start.UnixNano()),
			"endTimeUnixNano":   fmt.Sprint(s.End.UnixNano()),
		})
	}
	payload := Map{"resourceSpans": []Map{{
		"resource": Map{"attributes": []Map{{
			"key":   "service.name",
			"value": Map{"stringValue": e.Service},
		}}},
		"scopeSpans": []Map{{"spans": otlpSpans}},
	}}}
	body, _ := json.Marshal(payload)
	go func() {
		resp, err := e.Client.Post(e.Endpoint, "application/json", bytes.NewReader(body))
		if err == nil {
			resp.Body.Close()
		}
	}()
}
