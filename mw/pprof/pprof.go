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

// MountPprof registers runtime/pprof inspection endpoints under prefix (default "/debug/pprof").
func MountPprof(a *vayu.App, prefix ...string) *vayu.App {
	pfx := "/debug/pprof"
	if len(prefix) > 0 && prefix[0] != "" {
		pfx = strings.TrimRight(prefix[0], "/")
	}
	a.Get(pfx+"/", func(c vayu.Ctx) error {
		var sb strings.Builder
		sb.WriteString("profiles:\n")
		for _, p := range pprof.Profiles() {
			sb.WriteString(fmt.Sprintf("%s: %d\n", p.Name(), p.Count()))
		}
		sb.WriteString(fmt.Sprintf("goroutines: %d\n", runtime.NumGoroutine()))
		return c.SendString(sb.String())
	})
	a.Get(pfx+"/cmdline", func(c vayu.Ctx) error {
		return c.SendString(strings.Join(os.Args, "\x00"))
	})
	a.Get(pfx+"/:name", func(c vayu.Ctx) error {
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
	})
	return a
}
