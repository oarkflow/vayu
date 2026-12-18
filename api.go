package vayu

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/vayu/json"
)

const maxHTTPResponseBytes = 32 << 20

type HTTPCallOptions struct {
	// AllowPrivateAddresses opts into loopback, private, and link-local targets.
	// Keep this false for URLs influenced by users or workflow inputs.
	AllowPrivateAddresses bool
}

func newOutboundHTTPClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:               nil, // Requests must be checked at the actual peer, not delegated to a proxy.
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := resolveOutboundHost(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				if !allowPrivate && !publicOutboundIP(ip) {
					return nil, fmt.Errorf("vayu: outbound address %s is not public", ip)
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := validateOutboundURL(req.URL); err != nil {
				return err
			}
			if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return fmt.Errorf("vayu: refusing HTTPS-to-HTTP redirect")
			}
			if len(via) >= 10 {
				return fmt.Errorf("vayu: too many outbound redirects")
			}
			return nil
		},
	}
}

func resolveOutboundHost(ctx context.Context, host string) ([]net.IP, error) {
	if strings.Contains(host, "%") { // scoped IPv6 literals are local-link addresses.
		return nil, fmt.Errorf("vayu: scoped outbound IP addresses are not allowed")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("vayu: outbound host resolved to no addresses")
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		ips = append(ips, addr.IP)
	}
	return ips, nil
}

func publicOutboundIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Block non-public IPv4 special-purpose ranges not covered by IsPrivate.
	if v4 := ip.To4(); v4 != nil {
		for _, cidr := range []string{
			"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
			"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		} {
			_, network, _ := net.ParseCIDR(cidr)
			if network.Contains(v4) {
				return false
			}
		}
	} else {
		for _, cidr := range []string{"64:ff9b::/96", "64:ff9b:1::/48", "2001::/23", "2002::/16", "3fff::/20"} {
			_, network, _ := net.ParseCIDR(cidr)
			if network.Contains(ip) {
				return false
			}
		}
	}
	return true
}

var safeHTTPClient = newOutboundHTTPClient(false)
var privateHTTPClient = newOutboundHTTPClient(true)

func readHTTPResponse(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxHTTPResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxHTTPResponseBytes {
		return nil, fmt.Errorf("vayu: outbound response exceeds %d bytes", maxHTTPResponseBytes)
	}
	return data, nil
}

// HTTPCall performs an outbound API call (api.httpCall node backend).
func HTTPCall(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, []byte, error) {
	return HTTPCallWithOptions(ctx, method, url, headers, body, HTTPCallOptions{})
}

// HTTPCallWithOptions performs an outbound call with an explicit network policy.
func HTTPCallWithOptions(ctx context.Context, method, url string, headers map[string]string, body []byte, opts HTTPCallOptions) (int, []byte, error) {
	return doHTTPCall(ctx, method, url, headers, body, opts)
}

func doHTTPCall(ctx context.Context, method, rawURL string, headers map[string]string, body []byte, opts HTTPCallOptions) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), rawURL, rdr)
	if err != nil {
		return 0, nil, err
	}
	if err := validateOutboundURL(req.URL); err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := outboundClient(opts).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := readHTTPResponse(resp.Body)
	return resp.StatusCode, data, err
}

func httpCallFull(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, []byte, http.Header, error) {
	return httpCallFullWithOptions(ctx, method, url, headers, body, HTTPCallOptions{})
}

func httpCallFullWithOptions(ctx context.Context, method, rawURL string, headers map[string]string, body []byte, opts HTTPCallOptions) (int, []byte, http.Header, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), rawURL, rdr)
	if err != nil {
		return 0, nil, nil, err
	}
	if err := validateOutboundURL(req.URL); err != nil {
		return 0, nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := outboundClient(opts).Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := readHTTPResponse(resp.Body)
	return resp.StatusCode, data, resp.Header, err
}

func outboundClient(opts HTTPCallOptions) *http.Client {
	if opts.AllowPrivateAddresses {
		return privateHTTPClient
	}
	return safeHTTPClient
}

func validateOutboundURL(u *url.URL) error {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("vayu: outbound URL must be an http(s) URL without userinfo")
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("vayu: invalid outbound URL port")
		}
	}
	return nil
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
//	POST {prefix}/workflows    load/replace a JSON workflow (body)
//	POST {prefix}/workflows/validate   validate without activating
//	DELETE {prefix}/workflows/:name    remove a workflow
//	GET  {prefix}/executions   recent executions with traces
//	GET  {prefix}/routes       registered routes
//	GET  {prefix}/methods      method registry with semantics
//	GET  {prefix}/healthz      health check
//
// MountAdmin keeps the admin surface local by default, even if middleware is
// supplied. Use MountAdminWithAuth to deliberately expose it to remote clients.
func (a *App) MountAdmin(prefix string, mw ...Middleware) {
	mw = append(mw, adminLoopbackMiddleware())
	a.mountAdminRoutes(prefix, mw...)
}

// MountAdminWithAuth mounts the admin API for remote access behind auth.
// The caller is responsible for supplying a middleware that authenticates
// every request; ordinary logging or tracing middleware is not sufficient.
func (a *App) MountAdminWithAuth(prefix string, auth Middleware, mw ...Middleware) {
	if auth == nil {
		panic("vayu: MountAdminWithAuth requires an authentication middleware")
	}
	a.mountAdminRoutes(prefix, append([]Middleware{auth}, mw...)...)
}

func adminLoopbackMiddleware() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			ip := net.ParseIP(c.RemoteIP())
			if ip == nil || !ip.IsLoopback() {
				return Err(403, "admin API requires authentication from non-loopback clients")
			}
			return next(c)
		}
	}
}

// SetEditorHandler overrides the default built-in workflow editor UI handler
// served at {prefix}/ui by MountAdmin (for example, to render via SPL).
func (a *App) SetEditorHandler(h Handler) *App {
	if a != nil {
		a.customEditorUI = h
	}
	return a
}

func (a *App) mountAdminRoutes(prefix string, mw ...Middleware) {
	prefix = "/" + strings.Trim(prefix, "/")
	g := a.Group(prefix, mw...)
	g.Get("/healthz", func(c Ctx) error { return c.JSON(Map{"status": "ok"}) })
	g.Get("/ui", func(c Ctx) error {
		if a.customEditorUI != nil {
			return a.customEditorUI(c)
		}
		return editorHandler(c)
	})
	g.Get("/workflows", func(c Ctx) error { return c.JSON(a.Workflows()) })
	g.Post("/workflows", func(c Ctx) error {
		def, err := a.LoadWorkflowJSON(c.Body())
		if err != nil {
			return Err(400, err.Error())
		}
		c.Status(201)
		return c.JSON(Map{"loaded": def.Name})
	})
	g.Post("/workflows/validate", func(c Ctx) error {
		var def WorkflowDef
		if err := json.Unmarshal(c.Body(), &def); err != nil {
			c.Status(400)
			return c.JSON(Map{"ok": false, "error": "invalid JSON: " + err.Error()})
		}
		if err := a.ValidateWorkflow(def); err != nil {
			c.Status(400)
			return c.JSON(Map{"ok": false, "error": err.Error()})
		}
		return c.JSON(Map{"ok": true})
	})
	g.Delete("/workflows/:name", func(c Ctx) error {
		if !a.DeleteWorkflow(c.Params("name")) {
			return Err(404, "workflow not found")
		}
		return c.JSON(Map{"deleted": c.Params("name")})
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
