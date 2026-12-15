package vayu

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"
)

// Full lifecycle hooks (Phase 1). All zero-cost when unset: dispatch
// checks slice lengths before any hook work.
//
// App lifecycle: OnStartup → OnListen/OnReady → ... →
// OnShutdownStart → cleanup registry (LIFO) → OnShutdownComplete.
// Request lifecycle: OnRequest → PreHandler phases → handler →
// PostHandler → OnResponseStart → OnResponse.
// Fastify-style phases per route: app.Phase / route.Phase.
type Hooks struct {
	// App lifecycle
	OnStartup          []func(app *App)
	OnListen           []func(app *App, addr string)
	OnReady            []func(app *App)
	OnShutdown         []func(app *App) // compat: fires at shutdown start
	OnShutdownStart    []func(app *App)
	OnShutdownComplete []func(app *App)
	OnPluginInstall    []func(app *App, name string)
	OnConfigReload     []func(app *App)
	OnTemplateReload   []func(app *App)
	OnCertRenew        []func(app *App, domain string)

	// Connection lifecycle
	OnConnection      []func(conn net.Conn)
	OnConnectionClose []func(conn net.Conn)

	// Request lifecycle
	OnRequest       []func(c Ctx)
	OnHeaders       []func(c Ctx)
	OnBody          []func(c Ctx)
	OnRequestEnd    []func(c Ctx)
	PreHandler      []func(c Ctx) error
	PostHandler     []func(c Ctx) error
	OnResponseStart []func(c Ctx)
	OnResponse      []func(c Ctx, status int, dur time.Duration)
	OnError         []func(c Ctx, err error)
	// OnErrorRecover: return true if hook handled the response.
	OnErrorRecover     []func(c Ctx, err error) bool
	OnPanic            []func(c Ctx, recovered any)
	OnNotFound         []func(c Ctx) error
	OnMethodNotAllowed []func(c Ctx, allow []string) error

	// Realtime
	OnWebSocketConnect []func(c Ctx)
	OnWebSocketMessage []func(c Ctx, data []byte)
	OnWebSocketClose   []func(c Ctx)
	OnSSEConnect       []func(c Ctx)
	OnSSEDisconnect    []func(c Ctx)

	// Workflow / automation
	OnWorkflowStart []func(name string, c Ctx)
	OnNodeStart     []func(workflow, node string, c Ctx)
	OnNodeEnd       []func(workflow, node string, c Ctx, err error)
	OnWorkflowEnd   []func(name string, c Ctx, err error)
	OnTriggerFire   []func(kind, name string)

	// Routing
	OnRoute []func(r *Route)
}

// prioritized hook registration
type hookEntry struct {
	priority int
	seq      int
	fn       func(c Ctx) error
}

// OnCleanup registers a shutdown cleanup function, run LIFO during
// Shutdown with the shutdown context. Register DB closes, queue
// drains, file flushes, etc.
func (a *App) OnCleanup(name string, fn func(ctx context.Context) error) *App {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanups = append(a.cleanups, cleanupEntry{name, fn})
	return a
}

type cleanupEntry struct {
	name string
	fn   func(ctx context.Context) error
}

func (a *App) runCleanups(ctx context.Context) {
	a.mu.Lock()
	entries := a.cleanups
	a.cleanups = nil
	a.mu.Unlock()
	for i := len(entries) - 1; i >= 0; i-- {
		done := make(chan struct{})
		go func(fn func(context.Context) error) {
			defer close(done)
			_ = fn(ctx)
		}(entries[i].fn)
		select {
		case <-done:
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// Phase registers a Fastify-style request phase hook with priority
// (lower runs first). Phases: "preHandler", "postHandler".
func (a *App) Phase(phase string, priority int, fn func(c Ctx) error) *App {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.phaseSeq++
	e := hookEntry{priority, a.phaseSeq, fn}
	switch phase {
	case "preHandler":
		a.preHandlers = append(a.preHandlers, e)
		sort.Slice(a.preHandlers, func(i, j int) bool {
			if a.preHandlers[i].priority != a.preHandlers[j].priority {
				return a.preHandlers[i].priority < a.preHandlers[j].priority
			}
			return a.preHandlers[i].seq < a.preHandlers[j].seq
		})
	case "postHandler":
		a.postHandlers = append(a.postHandlers, e)
		sort.Slice(a.postHandlers, func(i, j int) bool {
			if a.postHandlers[i].priority != a.postHandlers[j].priority {
				return a.postHandlers[i].priority < a.postHandlers[j].priority
			}
			return a.postHandlers[i].seq < a.postHandlers[j].seq
		})
	default:
		panic("vayu: unknown phase " + phase)
	}
	return a
}

var _ = sync.Mutex{}
