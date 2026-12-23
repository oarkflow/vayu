package logger

import (
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Writer     io.Writer
	Format     string
	SkipPaths  []string
	TimeFormat string
}

type Option func(*Config)

func Writer(v io.Writer) Option            { return func(c *Config) { c.Writer = v } }
func Format(v string) Option               { return func(c *Config) { c.Format = v } }
func SkipPaths(v []string) Option          { return func(c *Config) { c.SkipPaths = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option      { return func(c *Config) { c.Enabled = &v } }
func TimeFormat(v string) Option { return func(c *Config) { c.TimeFormat = v } }

// Logger logs method, path, status, duration.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Writer: log.Writer(), Format: "text", TimeFormat: time.RFC3339}
	for _, o := range opts {
		o(&cfg)
	}
	out := cfg.Writer
	var mu sync.Mutex
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			for _, p := range cfg.SkipPaths {
				if c.Path() == p {
					return next(c)
				}
			}
			start := time.Now()
			method := cleanLog(c.Method())
			path := cleanLog(c.Path()) // request-controlled: strip control chars to prevent log injection
			err := next(c)
			mu.Lock()
			if cfg.Format == "json" {
				fmt.Fprintf(out, "{\"method\":%q,\"path\":%q,\"status\":%d,\"dur_ms\":%d}\n",
					method, path, c.StatusCode(), time.Since(start).Milliseconds())
			} else {
				fmt.Fprintf(out, "%s %s %s %d %s\n", time.Now().Format(cfg.TimeFormat),
					method, path, c.StatusCode(), time.Since(start).Round(time.Microsecond))
			}
			mu.Unlock()
			return err
		}
	}
}

// cleanLog copies s, replacing control characters (CR, LF, ESC, ...) so a
// crafted request cannot forge log lines or terminal escape sequences.
func cleanLog(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
