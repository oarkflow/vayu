package pprof

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"

	"github.com/oarkflow/vayu"
)

// Config configures MountPprofWithOptions. The zero value is the
// safe default: prefix /debug/pprof, loopback clients only.
type Config struct {
	Prefix      string
	AllowRemote bool
	Auth        vayu.Middleware
}

// Option configures the pprof mount.
type Option func(*Config)

func Prefix(v string) Option    { return func(c *Config) { c.Prefix = v } }
func AllowRemote(v bool) Option { return func(c *Config) { c.AllowRemote = v } }
func Auth(mw vayu.Middleware) Option {
	return func(c *Config) { c.Auth = mw }
}

// MountPprof registers runtime/pprof inspection endpoints under
// prefix (default "/debug/pprof"). Internal surface:
// loopback-or-auth by default — profiles and the process command
// line are never exposed to remote clients unless explicitly
// allowed via MountPprofWithOptions.
func MountPprof(a *vayu.App, prefix ...string) *vayu.App {
	cfg := Config{}
	if len(prefix) > 0 {
		cfg.Prefix = prefix[0]
	}
	return mount(a, cfg)
}

// MountPprofWithOptions is MountPprof with guard options:
// AllowRemote(true) exposes pprof to any client (dangerous),
// Auth(mw) requires authentication from every client.
func MountPprofWithOptions(a *vayu.App, opts ...Option) *vayu.App {
	cfg := Config{}
	for _, o := range opts {
		o(&cfg)
	}
	return mount(a, cfg)
}

func mount(a *vayu.App, cfg Config) *vayu.App {
	pfx := "/debug/pprof"
	if cfg.Prefix != "" {
		pfx = strings.TrimRight(cfg.Prefix, "/")
	}
	var guardOpts []vayu.InternalSurfaceOption
	if cfg.AllowRemote {
		guardOpts = append(guardOpts, vayu.InternalAllowRemote(true))
	}
	if cfg.Auth != nil {
		guardOpts = append(guardOpts, vayu.InternalAuth(cfg.Auth))
	}
	guard := vayu.InternalSurfaceGuard(a, "pprof", guardOpts...)
	a.Get(pfx+"/", guard(func(c vayu.Ctx) error {
		var sb strings.Builder
		sb.WriteString("profiles:\n")
		for _, p := range pprof.Profiles() {
			sb.WriteString(fmt.Sprintf("%s: %d\n", p.Name(), p.Count()))
		}
		sb.WriteString(fmt.Sprintf("goroutines: %d\n", runtime.NumGoroutine()))
		return c.SendString(sb.String())
	}))
	a.Get(pfx+"/cmdline", guard(func(c vayu.Ctx) error {
		return c.SendString(strings.Join(os.Args, "\x00"))
	}))
	a.Get(pfx+"/:name", guard(func(c vayu.Ctx) error {
		name := c.Params("name")
		p := pprof.Lookup(name)
		if p == nil {
			return vayu.Err(404, "unknown pprof profile: "+name)
		}
		debug := 1
		if q := c.Query("debug"); q != "" {
			if v, err := strconv.Atoi(q); err == nil {
				debug = v
			}
		}
		var buf bytes.Buffer
		if err := p.WriteTo(&buf, debug); err != nil {
			return err
		}
		c.Set("Content-Type", "text/plain; charset=utf-8")
		return c.SendString(buf.String())
	}))
	return a
}
