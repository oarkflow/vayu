package vayu

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
)

// Plugin is the extension point for integrations. Implement Install
// to register routes, middleware, workflow nodes, triggers, or hooks.
//
//	type MyPlugin struct{}
//	func (MyPlugin) Name() string { return "my-plugin" }
//	func (MyPlugin) Install(app *vayu.App) error {
//	    app.Get("/plugin", handler)
//	    app.RegisterNode("my.node", nodeHandler)
//	    return nil
//	}
//	app.UsePlugin(MyPlugin{})
type Plugin interface {
	Name() string
	Install(app *App) error
}

// PluginFunc adapts a function to Plugin.
type PluginFunc struct {
	PluginName string
	Fn         func(app *App) error
}

func (p PluginFunc) Name() string         { return p.PluginName }
func (p PluginFunc) Install(a *App) error { return p.Fn(a) }

// UsePlugin installs a plugin. Panics on install error (fail fast at
// startup, like route registration). Returns app for chaining.
func (a *App) UsePlugin(p Plugin) *App {
	a.mu.Lock()
	if a.plugins == nil {
		a.plugins = map[string]Plugin{}
	}
	if _, dup := a.plugins[p.Name()]; dup {
		a.mu.Unlock()
		panic("vayu: plugin already installed: " + p.Name())
	}
	a.plugins[p.Name()] = p
	a.mu.Unlock()
	if err := p.Install(a); err != nil {
		panic(fmt.Sprintf("vayu: plugin %s install: %v", p.Name(), err))
	}
	for _, fn := range a.hooks.OnPluginInstall {
		fn(a, p.Name())
	}
	return a
}

// Plugins returns installed plugin names (sorted).
func (a *App) Plugins() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	names := make([]string, 0, len(a.plugins))
	for n := range a.plugins {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Plugin returns an installed plugin by name.
func (a *App) Plugin(name string) (Plugin, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.plugins[name]
	return p, ok
}

// AddHook registers lifecycle hooks (any subset of fields).
func (a *App) AddHook(h Hooks) *App {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.hooks.OnStartup = append(a.hooks.OnStartup, h.OnStartup...)
	a.hooks.OnShutdown = append(a.hooks.OnShutdown, h.OnShutdown...)
	a.hooks.OnRequest = append(a.hooks.OnRequest, h.OnRequest...)
	a.hooks.OnResponse = append(a.hooks.OnResponse, h.OnResponse...)
	a.hooks.OnError = append(a.hooks.OnError, h.OnError...)
	a.hooks.OnRoute = append(a.hooks.OnRoute, h.OnRoute...)
	a.hooks.OnListen = append(a.hooks.OnListen, h.OnListen...)
	a.hooks.OnReady = append(a.hooks.OnReady, h.OnReady...)
	a.hooks.OnShutdownStart = append(a.hooks.OnShutdownStart, h.OnShutdownStart...)
	a.hooks.OnShutdownComplete = append(a.hooks.OnShutdownComplete, h.OnShutdownComplete...)
	a.hooks.OnPluginInstall = append(a.hooks.OnPluginInstall, h.OnPluginInstall...)
	a.hooks.OnConfigReload = append(a.hooks.OnConfigReload, h.OnConfigReload...)
	a.hooks.OnTemplateReload = append(a.hooks.OnTemplateReload, h.OnTemplateReload...)
	a.hooks.OnCertRenew = append(a.hooks.OnCertRenew, h.OnCertRenew...)
	a.hooks.OnConnection = append(a.hooks.OnConnection, h.OnConnection...)
	a.hooks.OnConnectionClose = append(a.hooks.OnConnectionClose, h.OnConnectionClose...)
	a.hooks.OnHeaders = append(a.hooks.OnHeaders, h.OnHeaders...)
	a.hooks.OnBody = append(a.hooks.OnBody, h.OnBody...)
	a.hooks.OnRequestEnd = append(a.hooks.OnRequestEnd, h.OnRequestEnd...)
	a.hooks.PreHandler = append(a.hooks.PreHandler, h.PreHandler...)
	a.hooks.PostHandler = append(a.hooks.PostHandler, h.PostHandler...)
	a.hooks.OnResponseStart = append(a.hooks.OnResponseStart, h.OnResponseStart...)
	a.hooks.OnErrorRecover = append(a.hooks.OnErrorRecover, h.OnErrorRecover...)
	a.hooks.OnPanic = append(a.hooks.OnPanic, h.OnPanic...)
	a.hooks.OnNotFound = append(a.hooks.OnNotFound, h.OnNotFound...)
	a.hooks.OnMethodNotAllowed = append(a.hooks.OnMethodNotAllowed, h.OnMethodNotAllowed...)
	a.hooks.OnWebSocketConnect = append(a.hooks.OnWebSocketConnect, h.OnWebSocketConnect...)
	a.hooks.OnWebSocketMessage = append(a.hooks.OnWebSocketMessage, h.OnWebSocketMessage...)
	a.hooks.OnWebSocketClose = append(a.hooks.OnWebSocketClose, h.OnWebSocketClose...)
	a.hooks.OnSSEConnect = append(a.hooks.OnSSEConnect, h.OnSSEConnect...)
	a.hooks.OnSSEDisconnect = append(a.hooks.OnSSEDisconnect, h.OnSSEDisconnect...)
	a.hooks.OnWorkflowStart = append(a.hooks.OnWorkflowStart, h.OnWorkflowStart...)
	a.hooks.OnNodeStart = append(a.hooks.OnNodeStart, h.OnNodeStart...)
	a.hooks.OnNodeEnd = append(a.hooks.OnNodeEnd, h.OnNodeEnd...)
	a.hooks.OnWorkflowEnd = append(a.hooks.OnWorkflowEnd, h.OnWorkflowEnd...)
	a.hooks.OnTriggerFire = append(a.hooks.OnTriggerFire, h.OnTriggerFire...)
	return a
}

func (a *App) fireStartup() {
	for _, fn := range a.hooks.OnStartup {
		fn(a)
	}
}

func (a *App) fireShutdown() {
	for _, fn := range a.hooks.OnShutdown {
		fn(a)
	}
}

const (
	ansiReset     = "\x1b[0m"
	ansiBoldCyan  = "\x1b[1;36m"
	ansiBoldWhite = "\x1b[1;37m"
	ansiBoldGreen = "\x1b[1;32m"
	ansiYellow    = "\x1b[33m"
	ansiBlue      = "\x1b[34m"
	ansiMagenta   = "\x1b[35m"
	ansiWhite     = "\x1b[37m"
	ansiDimGray   = "\x1b[90m"
)

// Banner returns the startup banner text.
func (a *App) Banner(addr string) string {
	if a.cfg.Banner != "" {
		return a.cfg.Banner
	}
	name := a.cfg.AppName
	if name == "" {
		name = "Vayu"
	}
	useColor := os.Getenv("NO_COLOR") == ""
	c := func(code, s string) string {
		if !useColor {
			return s
		}
		return code + s + ansiReset
	}

	var b strings.Builder
	b.WriteString("\n")
	b.WriteString(c(ansiBoldCyan, "  ╦  ╦┌─┐┬ ┬┬ ┬") + "\n")
	b.WriteString(c(ansiBoldCyan, "  ╚╗╔╝├─┤└┬┘│ │") + "\n")
	b.WriteString(c(ansiBoldCyan, "   ╚╝ ┴ ┴ ┴ └─┘") + "  " + c(ansiBoldWhite, name) + " " + c(ansiYellow, "v"+Version) + "\n")
	displayURL := addr
	switch {
	case strings.HasPrefix(addr, "[::]:"):
		displayURL = "http://localhost:" + strings.TrimPrefix(addr, "[::]:")
	case strings.HasPrefix(addr, "0.0.0.0:"):
		displayURL = "http://localhost:" + strings.TrimPrefix(addr, "0.0.0.0:")
	case strings.HasPrefix(addr, ":"):
		displayURL = "http://localhost" + addr
	case !strings.Contains(addr, "://"):
		displayURL = "http://" + addr
	}
	arrow := c(ansiBoldGreen, "  ➜  ")
	b.WriteString(arrow + c(ansiDimGray, "Listening on ") + c(ansiBoldCyan, displayURL) + "\n")
	b.WriteString(arrow + fmt.Sprintf("%s %s  %s %s  %s %s  %s %s\n",
		c(ansiDimGray, "Routes:"), c(ansiBoldWhite, fmt.Sprint(len(a.Routes()))),
		c(ansiDimGray, "Plugins:"), c(ansiBoldWhite, fmt.Sprint(len(a.Plugins()))),
		c(ansiDimGray, "Go:"), c(ansiWhite, runtime.Version()),
		c(ansiDimGray, "CPUs:"), c(ansiWhite, fmt.Sprint(runtime.NumCPU())),
	))
	var protos []string
	if a.cfg.Protocols&HTTP1 != 0 {
		protos = append(protos, "HTTP/1.1")
	}
	if a.cfg.Protocols&HTTP2 != 0 {
		protos = append(protos, "HTTP/2")
	}
	if a.cfg.Protocols&HTTP3 != 0 {
		protos = append(protos, "HTTP/3")
	}
	if a.cfg.Protocols&WebSocketProto != 0 {
		protos = append(protos, "WebSocket")
	}
	if a.cfg.Protocols&SSEProto != 0 {
		protos = append(protos, "SSE")
	}
	if len(protos) > 0 {
		b.WriteString(arrow + c(ansiDimGray, "Protocols: ") + c(ansiMagenta, strings.Join(protos, ", ")) + "\n")
	}
	if names := a.Plugins(); len(names) > 0 {
		b.WriteString(arrow + c(ansiDimGray, "Plugins: ") + c(ansiBlue, strings.Join(names, ", ")) + "\n")
	}
	return b.String()
}

func (a *App) printBanner(addr string) {
	if a.cfg.DisableStartupMessage {
		return
	}
	fmt.Fprintln(os.Stdout, a.Banner(addr))
}
