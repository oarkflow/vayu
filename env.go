package vayu

import (
	"crypto/sha256"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- .env configuration (robust) ----
//
// Config{EnvFile: ".env", EnvReload: true}:
//   - Loads .env at startup (before Listen) into app env + process env
//   - Watches the file; on change reloads ENTIRE application:
//     re-parse env, re-apply config (name, banner, rendering/views,
//     hardened secret), fire OnConfigReload hooks, gracefully restart
//     the listener on the same address
//   - Invalid .env on reload: keeps previous config, logs error,
//     does NOT crash the running app (robust)
//
// Parser supports: export KEY=val, quotes (single literal, double with
// escapes), inline comments (unquoted), ${VAR} interpolation,
// empty values, CRLF, duplicate keys (last wins).

type envStore struct {
	mu     sync.RWMutex
	values map[string]string
	path   string
	hash   [32]byte
}

var envVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// ParseEnv parses .env content robustly.
func ParseEnv(data []byte) (map[string]string, error) {
	out := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for ln, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("env: line %d: missing '='", ln+1)
		}
		k = strings.TrimSpace(k)
		if k == "" {
			return nil, fmt.Errorf("env: line %d: empty key", ln+1)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			v = v[1 : len(v)-1] // literal
		} else if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			unq, err := strconv.Unquote(v)
			if err != nil {
				return nil, fmt.Errorf("env: line %d: bad quoted value", ln+1)
			}
			v = unq
		} else {
			// strip inline comment
			if i := strings.Index(v, " #"); i >= 0 {
				v = strings.TrimSpace(v[:i])
			}
		}
		// ${VAR} interpolation from earlier keys + process env
		v = envVarRe.ReplaceAllStringFunc(v, func(m string) string {
			name := envVarRe.FindStringSubmatch(m)[1]
			if val, ok := out[name]; ok {
				return val
			}
			return os.Getenv(name)
		})
		out[k] = v
	}
	return out, nil
}

// LoadEnvFile loads + applies .env (overrides process env for app keys).
func (a *App) LoadEnvFile(path string) error {
	if a.env == nil {
		a.env = &envStore{values: map[string]string{}, path: path}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	values, err := ParseEnv(data)
	if err != nil {
		return err
	}
	a.env.mu.Lock()
	a.env.values = values
	a.env.path = path
	a.env.hash = sha256.Sum256(data)
	a.env.mu.Unlock()
	if err := a.checkEnvKeys(values); err != nil {
		return err
	}
	for k, v := range values {
		os.Setenv(k, v)
	}
	if err := a.applyEnvConfig(values); err != nil {
		return err
	}
	a.resolveConfig()
	return nil
}

// knownEnvKeys are the VAYU_* keys the framework itself consumes.
// An unknown VAYU_* key in .env is almost certainly a misspelling of
// one of these (VAYU_HARDENEDD, VAYU_AUTH_SECRETT) that would
// otherwise silently do nothing, so it fails load unless
// Config.AllowUnknownConfigKeys opts out. Non-VAYU_ keys are the
// application's own and are never rejected.
var knownEnvKeys = map[string]bool{
	"VAYU_ADDR": true, "VAYU_CELLS": true, "VAYU_REACTOR": true,
	"VAYU_MAX_CONNS": true, "VAYU_ADMIN_PATH": true,
	"VAYU_METRICS_PATH": true, "VAYU_HTTP3_ADDR": true,
	"VAYU_APP_NAME": true, "VAYU_BANNER": true,
	"VAYU_MAX_BODY_BYTES": true, "VAYU_VIEWS_DIR": true,
	"VAYU_LAYOUT": true, "VAYU_AUTH_SECRET": true,
	"VAYU_HARDENED": true, "VAYU_HARDENED_NO_AUTH": true,
	"VAYU_ALLOW_PLAIN_HTTP":          true,
	"VAYU_ALLOW_UNKNOWN_CONFIG_KEYS": true,
	"VAYU_CRED_KEY":                  true, "VAYU_DEBUG": true, "VAYU_WORKER": true,
	"VAYU_UPGRADE_FD": true, "VAYU_UPGRADE_READY_FD": true,
	"AUTH_SECRET": true,
}

func (a *App) checkEnvKeys(values map[string]string) error {
	if a.cfg.AllowUnknownConfigKeys {
		return nil
	}
	var unknown []string
	for k := range values {
		if strings.HasPrefix(k, "VAYU_") && !knownEnvKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("env: unknown VAYU_* key(s) %s (misspelling? set Config.AllowUnknownConfigKeys to ignore)",
			strings.Join(unknown, ", "))
	}
	return nil
}

func envBoolValue(values map[string]string, key string) (bool, bool, error) {
	v, ok := values[key]
	if !ok || v == "" {
		return false, false, nil
	}
	switch strings.ToLower(v) {
	case "true", "1", "yes", "on":
		return true, true, nil
	case "false", "0", "no", "off":
		return false, true, nil
	}
	return false, true, fmt.Errorf("env: %s=%q is not a boolean", key, v)
}

// applyEnvConfig maps known VAYU_* keys onto app config + rendering.
func (a *App) applyEnvConfig(values map[string]string) error {
	if v := values["VAYU_APP_NAME"]; v != "" {
		a.cfg.AppName = v
	}
	if v := values["VAYU_BANNER"]; v != "" {
		a.cfg.Banner = v
	}
	if v := values["AUTH_SECRET"]; v != "" {
		a.cfg.AuthSecret = v
	}
	if v := values["VAYU_AUTH_SECRET"]; v != "" {
		a.cfg.AuthSecret = v
	}
	if v := values["VAYU_MAX_BODY_BYTES"]; v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("env: VAYU_MAX_BODY_BYTES=%q is not an integer", v)
		}
		a.cfg.MaxBodyBytes = n
	}
	// Hardened itself must be set in code (Config.Hardened) before
	// New(), because the hardener installs middleware then. A .env
	// that asks for it on a non-hardened app would silently do
	// nothing, so it is an error instead.
	if hardened, set, err := envBoolValue(values, "VAYU_HARDENED"); err != nil {
		return err
	} else if set && hardened && !a.cfg.Hardened {
		return fmt.Errorf("env: VAYU_HARDENED=true cannot enable Hardened after New(); set Config.Hardened in code")
	}
	if noAuth, set, err := envBoolValue(values, "VAYU_HARDENED_NO_AUTH"); err != nil {
		return err
	} else if set {
		a.cfg.HardenedNoAuth = noAuth
	}
	if plain, set, err := envBoolValue(values, "VAYU_ALLOW_PLAIN_HTTP"); err != nil {
		return err
	} else if set {
		a.cfg.AllowPlainHTTP = plain
	}
	// Rendering config: views dir + layout, robust reload
	// (parse into new engine; on error keep old templates).
	viewsDir := values["VAYU_VIEWS_DIR"]
	layout := values["VAYU_LAYOUT"]
	if viewsDir != "" {
		if err := a.reloadTemplates(viewsDir, layout); err != nil {
			a.Logger().Error("env: template reload failed, keeping previous", Map{
				"dir": viewsDir, "error": err.Error(),
			})
		}
	} else if layout != "" {
		a.Layout(layout)
	}
	return nil
}

// reloadTemplates atomically swaps templates; error keeps old set.
func (a *App) reloadTemplates(dir, layout string) error {
	old := a.templates
	fresh := newPageEngine()
	a.templates = fresh
	if err := a.Templates(dir + "/*.html"); err != nil {
		a.templates = old
		return err
	}
	if layout != "" {
		a.Layout(layout)
	} else if old != nil {
		a.templates.layout = old.layout
	}
	for _, fn := range a.hooks.OnTemplateReload {
		fn(a)
	}
	return nil
}

// Env returns app env value (falls back to process env).
func (a *App) Env(key string, def ...string) string {
	if a.env != nil {
		a.env.mu.RLock()
		v, ok := a.env.values[key]
		a.env.mu.RUnlock()
		if ok {
			return v
		}
	}
	if v := os.Getenv(key); v != "" {
		return v
	}
	if len(def) > 0 {
		return def[0]
	}
	return ""
}

func (a *App) EnvInt(key string, def int) int {
	if n, err := strconv.Atoi(a.Env(key)); err == nil {
		return n
	}
	return def
}
func (a *App) EnvBool(key string, def bool) bool {
	switch strings.ToLower(a.Env(key)) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	}
	return def
}
func (a *App) EnvDuration(key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(a.Env(key)); err == nil {
		return d
	}
	return def
}

// RequireEnv validates required keys present (fail fast at startup).
func (a *App) RequireEnv(keys ...string) error {
	var missing []string
	for _, k := range keys {
		if a.Env(k) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("env: missing required keys: %s", strings.Join(missing, ", "))
	}
	return nil
}

// watchEnv polls .env; on change triggers full app reload.
// Returns stop func. Invalid file: log + keep running (robust).
func (a *App) watchEnv(path string, interval time.Duration) func() {
	if interval == 0 {
		interval = time.Second
	}
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				data, err := os.ReadFile(path)
				if err != nil {
					continue
				}
				hash := sha256.Sum256(data)
				a.env.mu.RLock()
				changed := hash != a.env.hash
				a.env.mu.RUnlock()
				if !changed {
					continue
				}
				// debounce: wait for write to settle
				time.Sleep(100 * time.Millisecond)
				data2, err := os.ReadFile(path)
				if err != nil || sha256.Sum256(data2) != hash {
					continue
				}
				if _, err := ParseEnv(data2); err != nil {
					a.Logger().Error("env: invalid .env, keeping previous config", Map{
						"error": err.Error(),
					})
					// update hash so we don't spam; next fix reloads
					a.env.mu.Lock()
					a.env.hash = hash
					a.env.mu.Unlock()
					continue
				}
				a.Logger().Info("env: .env changed, reloading application", Map{"path": path})
				a.requestReload()
			}
		}
	}()
	return func() { close(stop) }
}

// requestReload signals Listen loop to restart with fresh env.
func (a *App) requestReload() {
	a.mu.Lock()
	a.reloadRequested = true
	a.mu.Unlock()
	// unblock waitShutdown
	a.signalDone()
}

func (a *App) signalDone() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closing {
		close(a.done)
		a.closing = true
		a.closingFlag.Store(true)
	}
}

// resetForReload prepares app state for listener restart.
func (a *App) resetForReload() {
	a.mu.Lock()
	a.done = make(chan struct{})
	a.closing = false
	a.closingFlag.Store(false)
	a.reloadRequested = false
	a.listeners = nil
	a.mu.Unlock()
}
