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
	exts []extensionRegistration
	next uint64
}

type extensionRegistration struct {
	id    uint64
	ext   Extension
	owner *App
}

var globalExtensions = &extensionRegistry{byID: map[string]any{}}

// RegisterExtension registers any extension value by kind+name.
func RegisterExtension(kind, name string, impl any) {
	panicIfFrozen("extension")
	globalExtensions.mu.Lock()
	defer globalExtensions.mu.Unlock()
	id := kind + "/" + name
	if _, exists := globalExtensions.byID[id]; exists {
		panic("vayu: duplicate extension registration: " + id)
	}
	globalExtensions.byID[id] = impl
	if e, ok := impl.(Extension); ok {
		globalExtensions.next++
		globalExtensions.exts = append(globalExtensions.exts, extensionRegistration{
			id: globalExtensions.next, ext: e,
		})
	}
}
func ResolveExtension[T any](kind, name string) (T, bool) {
	globalExtensions.mu.RLock()
	defer globalExtensions.mu.RUnlock()
	v, ok := globalExtensions.byID[kind+"/"+name].(T)
	return v, ok
}
func (a *App) StartExtensions() error {
	a.extensionMu.Lock()
	defer a.extensionMu.Unlock()
	a.mu.Lock()
	if a.extensionsStarted {
		a.mu.Unlock()
		return nil
	}
	globalExtensions.mu.Lock()
	for _, registration := range globalExtensions.exts {
		if registration.owner != nil && registration.owner != a {
			globalExtensions.mu.Unlock()
			a.mu.Unlock()
			return fmt.Errorf("vayu: extension %s is already owned by another app", registration.ext.Name())
		}
	}
	registrations := append([]extensionRegistration(nil), globalExtensions.exts...)
	reserved := make([]uint64, 0, len(registrations))
	for i := range globalExtensions.exts {
		globalExtensions.exts[i].owner = a
		reserved = append(reserved, globalExtensions.exts[i].id)
	}
	globalExtensions.mu.Unlock()
	a.extensionsStarted = true
	a.mu.Unlock()
	started := make([]uint64, 0, len(registrations))
	for _, registration := range registrations {
		if err := registration.ext.Init(a); err != nil {
			_ = registration.ext.Stop()
			a.releaseExtensions(started, reserved)
			return err
		}
		if err := registration.ext.Start(); err != nil {
			_ = registration.ext.Stop()
			a.releaseExtensions(started, reserved)
			return err
		}
		started = append(started, registration.id)
	}
	a.mu.Lock()
	a.activeExtensionIDs = reserved
	a.mu.Unlock()
	return nil
}
func (a *App) StopExtensions() {
	a.extensionMu.Lock()
	defer a.extensionMu.Unlock()
	a.mu.Lock()
	ids := append([]uint64(nil), a.activeExtensionIDs...)
	a.activeExtensionIDs = nil
	a.mu.Unlock()
	a.releaseExtensions(ids, ids)
}

func (a *App) releaseExtensions(started, reserved []uint64) {
	if len(reserved) == 0 {
		a.mu.Lock()
		a.extensionsStarted = false
		a.mu.Unlock()
		return
	}
	var stop []Extension
	startedSet := make(map[uint64]bool, len(started))
	for _, id := range started {
		startedSet[id] = true
	}
	globalExtensions.mu.RLock()
	for i := len(reserved) - 1; i >= 0; i-- {
		for j := range globalExtensions.exts {
			if globalExtensions.exts[j].id == reserved[i] && globalExtensions.exts[j].owner == a {
				if startedSet[reserved[i]] {
					stop = append(stop, globalExtensions.exts[j].ext)
				}
				break
			}
		}
	}
	globalExtensions.mu.RUnlock()
	for _, ext := range stop {
		_ = ext.Stop()
	}
	globalExtensions.mu.Lock()
	for i := range globalExtensions.exts {
		for _, id := range reserved {
			if globalExtensions.exts[i].id == id && globalExtensions.exts[i].owner == a {
				globalExtensions.exts[i].owner = nil
				break
			}
		}
	}
	globalExtensions.mu.Unlock()
	a.mu.Lock()
	a.extensionsStarted = false
	a.mu.Unlock()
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
