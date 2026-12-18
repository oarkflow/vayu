package vayu

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- Configuration tree: defaults + .env override + dot notation ----
//
// Define defaults as a nested tree; leaves bind to env keys.
// Missing env key -> default is used. Access via dot notation:
//
//	app := vayu.New(vayu.Config{
//	    EnvFile: ".env", EnvReload: true,
//	    Defaults: vayu.Map{
//	        "app": vayu.Map{
//	            "name":  vayu.FromEnv("APP_NAME", "vayu"),
//	            "debug": vayu.FromEnv("APP_DEBUG", false),
//	        },
//	        "server": vayu.Map{
//	            "port":    vayu.FromEnv("PORT", 3000),
//	            "timeout": vayu.FromEnv("TIMEOUT", 30*time.Second),
//	        },
//	        "database": vayu.Map{
//	            "url": vayu.FromEnv("DATABASE_URL", "sqlite://local.db"),
//	            "pool": vayu.Map{"max": vayu.FromEnv("DB_POOL_MAX", 10)},
//	        },
//	    },
//	})
//
//	app.ConfigBool("app.debug")
//	app.ConfigInt("server.port")
//	app.ConfigString("database.url")
//	app.ConfigGet("database.pool.max")
//
// Env values are parsed to the default's type (bool/int/float/
// duration/string). On .env reload the tree re-resolves automatically.

type envBinding struct {
	Key     string
	Default any
}

// FromEnv binds a config leaf to an env key with a default value.
func FromEnv(key string, def any) envBinding {
	return envBinding{Key: key, Default: def}
}

type configTree struct {
	mu       sync.RWMutex
	defaults Map
	resolved Map
}

// SetDefaults defines the config tree (also via Config.Defaults).
func (a *App) SetDefaults(defaults Map) *App {
	a.configTree = &configTree{defaults: defaults}
	a.resolveConfig()
	return a
}

func (a *App) resolveConfig() {
	if a.configTree == nil {
		return
	}
	resolved := a.resolveNode(a.configTree.defaults).(Map)
	a.configTree.mu.Lock()
	a.configTree.resolved = resolved
	a.configTree.mu.Unlock()
}

func (a *App) resolveNode(node any) any {
	switch n := node.(type) {
	case Map:
		out := Map{}
		for k, v := range n {
			out[k] = a.resolveNode(v)
		}
		return out
	case map[string]any:
		out := Map{}
		for k, v := range n {
			out[k] = a.resolveNode(v)
		}
		return out
	case envBinding:
		raw := a.Env(n.Key)
		if raw == "" {
			return n.Default
		}
		return parseEnvValue(raw, n.Default)
	default:
		return node // plain default value
	}
}

func parseEnvValue(raw string, def any) any {
	switch def.(type) {
	case bool:
		switch strings.ToLower(raw) {
		case "true", "1", "yes", "on":
			return true
		case "false", "0", "no", "off":
			return false
		}
		return def
	case int:
		if n, err := strconv.Atoi(raw); err == nil {
			return n
		}
	case int64:
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return n
		}
	case float64:
		if f, err := strconv.ParseFloat(raw, 64); err == nil {
			return f
		}
	case time.Duration:
		if d, err := time.ParseDuration(raw); err == nil {
			return d
		}
	case string:
		return raw
	}
	return def
}

// ConfigGet returns value by dot notation ("app.debug").
func (a *App) ConfigGet(path string) any {
	if a.configTree == nil {
		return nil
	}
	a.configTree.mu.RLock()
	defer a.configTree.mu.RUnlock()
	var cur any = a.configTree.resolved
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(Map)
		if !ok {
			return nil
		}
		cur, ok = m[part]
		if !ok {
			return nil
		}
	}
	return cur
}

// ConfigHas reports whether dot path exists.
func (a *App) ConfigHas(path string) bool { return a.ConfigGet(path) != nil }

// ConfigAll returns the full resolved config tree.
func (a *App) ConfigAll() Map {
	if a.configTree == nil {
		return Map{}
	}
	a.configTree.mu.RLock()
	defer a.configTree.mu.RUnlock()
	return a.configTree.resolved
}

func (a *App) ConfigString(path string, def ...string) string {
	if v, ok := a.ConfigGet(path).(string); ok {
		return v
	}
	if len(def) > 0 {
		return def[0]
	}
	return ""
}
func (a *App) ConfigBool(path string, def ...bool) bool {
	if v, ok := a.ConfigGet(path).(bool); ok {
		return v
	}
	if len(def) > 0 {
		return def[0]
	}
	return false
}
func (a *App) ConfigInt(path string, def ...int) int {
	switch v := a.ConfigGet(path).(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	if len(def) > 0 {
		return def[0]
	}
	return 0
}
func (a *App) ConfigFloat(path string, def ...float64) float64 {
	switch v := a.ConfigGet(path).(type) {
	case float64:
		return v
	case int:
		return float64(v)
	}
	if len(def) > 0 {
		return def[0]
	}
	return 0
}
func (a *App) ConfigDuration(path string, def ...time.Duration) time.Duration {
	if v, ok := a.ConfigGet(path).(time.Duration); ok {
		return v
	}
	if len(def) > 0 {
		return def[0]
	}
	return 0
}

// ConfigSet overrides a value by dot notation at runtime.
func (a *App) ConfigSet(path string, value any) error {
	if a.configTree == nil {
		a.configTree = &configTree{defaults: Map{}, resolved: Map{}}
	}
	a.configTree.mu.Lock()
	defer a.configTree.mu.Unlock()
	parts := strings.Split(path, ".")
	cur := a.configTree.resolved
	for _, part := range parts[:len(parts)-1] {
		next, ok := cur[part].(Map)
		if !ok {
			next = Map{}
			cur[part] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = value
	return nil
}

var _ = fmt.Sprint

// ---- Config files: config/app.go, config/database.go, ... ----
//
// Split configuration across files in a config package; each file
// registers its section in init(), blank-import the package:
//
//	// config/app.go
//	package config
//	import "github.com/oarkflow/vayu"
//	func init() {
//	    vayu.RegisterConfig("app", vayu.Map{
//	        "name":  vayu.FromEnv("APP_NAME", "vayu-app"),
//	        "debug": vayu.FromEnv("APP_DEBUG", false),
//	    })
//	}
//
//	// config/database.go — RegisterConfig("database", ...)
//	// config/cache.go    — RegisterConfig("cache", ...)
//	// main.go: import _ "myapp/config"
//
// Sections merge into the config tree; explicit Config.Defaults
// in vayu.New override registered sections key-by-key.

var (
	registeredMu     sync.Mutex
	registeredConfig = Map{}
)

// RegisterConfig registers a config section (from config/*.go files).
func RegisterConfig(section string, values Map) {
	registeredMu.Lock()
	defer registeredMu.Unlock()
	if existing, ok := registeredConfig[section].(Map); ok {
		for k, v := range values {
			existing[k] = v
		}
		return
	}
	registeredConfig[section] = values
}

// RegisteredConfig returns merged registered sections.
func RegisteredConfig() Map {
	registeredMu.Lock()
	defer registeredMu.Unlock()
	out := Map{}
	for k, v := range registeredConfig {
		out[k] = v
	}
	return out
}

func mergeConfig(base, override Map) Map {
	out := Map{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		if vm, ok := v.(Map); ok {
			if bm, ok := out[k].(Map); ok {
				out[k] = mergeConfig(bm, vm)
				continue
			}
		}
		out[k] = v
	}
	return out
}
