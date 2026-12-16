package vayu

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// ---- Plugin manifest + capability negotiation ----
type PluginInfo struct {
	Name           string
	Version        string
	MinCoreVersion string
	Capabilities   []string
}
type ManifestPlugin interface {
	Plugin
	Manifest() PluginInfo
}

func versionAtLeast(have, want string) bool {
	h := strings.Split(have, ".")
	w := strings.Split(want, ".")
	for i := 0; i < 3; i++ {
		var hv, wv int
		if i < len(h) {
			hv, _ = strconv.Atoi(h[i])
		}
		if i < len(w) {
			wv, _ = strconv.Atoi(w[i])
		}
		if hv != wv {
			return hv > wv
		}
	}
	return true
}

// CheckPluginCompat validates a manifest against core version.
func CheckPluginCompat(m PluginInfo) error {
	if m.MinCoreVersion != "" && !versionAtLeast(Version, m.MinCoreVersion) {
		return fmt.Errorf("plugin %s requires vayu >= %s (have %s)", m.Name, m.MinCoreVersion, Version)
	}
	return nil
}

// ---- Typed extension registry with lifecycle ----
type Extension interface {
	Name() string
	Init(app *App) error
	Start() error
	Stop() error
	Health() error
}
type extensionRegistry struct {
	mu   sync.RWMutex
	byID map[string]any
	exts []Extension
}

var globalExtensions = &extensionRegistry{byID: map[string]any{}}

// RegisterExtension registers any extension value by kind+name.
func RegisterExtension(kind, name string, impl any) {
	panicIfFrozen("extension")
	globalExtensions.mu.Lock()
	defer globalExtensions.mu.Unlock()
	globalExtensions.byID[kind+"/"+name] = impl
	if e, ok := impl.(Extension); ok {
		globalExtensions.exts = append(globalExtensions.exts, e)
	}
}
func ResolveExtension[T any](kind, name string) (T, bool) {
	globalExtensions.mu.RLock()
	defer globalExtensions.mu.RUnlock()
	v, ok := globalExtensions.byID[kind+"/"+name].(T)
	return v, ok
}
func (a *App) StartExtensions() error {
	for _, e := range globalExtensions.exts {
		if err := e.Init(a); err != nil {
			return err
		}
		if err := e.Start(); err != nil {
			return err
		}
	}
	return nil
}
func (a *App) StopExtensions() {
	for i := len(globalExtensions.exts) - 1; i >= 0; i-- {
		_ = globalExtensions.exts[i].Stop()
	}
}

// ---- Middleware ordering metadata ----
type MiddlewareMeta struct {
	Name     string
	Before   []string
	After    []string
	Requires []string
}

var middlewareMetas = map[string]MiddlewareMeta{}

func RegisterMiddlewareMeta(m MiddlewareMeta) {
	panicIfFrozen("middleware metadata")
	middlewareMetas[m.Name] = m
}

// ValidateMiddlewareOrder checks declared order constraints.
func ValidateMiddlewareOrder(order []string) error {
	pos := map[string]int{}
	for i, n := range order {
		pos[n] = i
	}
	for _, n := range order {
		m := middlewareMetas[n]
		for _, b := range m.Before {
			if p, ok := pos[b]; ok && pos[n] > p {
				return fmt.Errorf("middleware %s must run before %s", n, b)
			}
		}
		for _, a := range m.After {
			if p, ok := pos[a]; ok && pos[n] < p {
				return fmt.Errorf("middleware %s must run after %s", n, a)
			}
		}
		for _, r := range m.Requires {
			if _, ok := pos[r]; !ok {
				return fmt.Errorf("middleware %s requires %s", n, r)
			}
		}
	}
	return nil
}

// ---- Typed event bus ----
type Event struct {
	Name string
	Data any
}
type EventBus struct {
	mu   sync.RWMutex
	subs map[string][]func(Event)
	dlq  []Event
}

func NewEventBus() *EventBus { return &EventBus{subs: map[string][]func(Event){}} }
func (b *EventBus) Subscribe(name string, fn func(Event)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subs[name] = append(b.subs[name], fn)
}
func (b *EventBus) Publish(e Event) {
	b.mu.RLock()
	subs := append([]func(Event){}, b.subs[e.Name]...)
	b.mu.RUnlock()
	for _, fn := range subs {
		func() {
			defer func() {
				if recover() != nil {
					b.mu.Lock()
					b.dlq = append(b.dlq, e)
					b.mu.Unlock()
				}
			}()
			fn(e)
		}()
	}
}
func (b *EventBus) DLQ() []Event { return append([]Event{}, b.dlq...) }

// ---- Config schema validation ----
type ConfigField struct {
	Path     string
	Type     string // string|bool|int|float|duration
	Required bool
}

func (a *App) ValidateConfigSchema(fields []ConfigField) error {
	for _, f := range fields {
		v := a.ConfigGet(f.Path)
		if v == nil {
			if f.Required {
				return fmt.Errorf("config %s is required", f.Path)
			}
			continue
		}
		ok := true
		switch f.Type {
		case "string":
			_, ok = v.(string)
		case "bool":
			_, ok = v.(bool)
		case "int":
			_, ok = v.(int)
		case "float":
			_, ok = v.(float64)
		}
		if !ok {
			return fmt.Errorf("config %s must be %s (got %T)", f.Path, f.Type, v)
		}
	}
	return nil
}
