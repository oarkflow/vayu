package decompress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"io"
	"strings"

	"github.com/oarkflow/vayu"
)

type Config struct {
	MaxBytes int64
	Skip     func(c vayu.Ctx) bool
	Enabled  *bool
}

type Option func(*Config)

func MaxBytes(n int64) Option              { return func(c *Config) { c.MaxBytes = n } }
func Enabled(v bool) Option                { return func(c *Config) { c.Enabled = &v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }

// Decompress inflates gzip/deflate request bodies up to MaxBytes (default 10 MiB).
func New(opts ...Option) vayu.Middleware {
	cfg := Config{MaxBytes: 10 << 20}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			enc := strings.ToLower(strings.TrimSpace(c.Get("Content-Encoding")))
			if enc != "gzip" && enc != "deflate" {
				return next(c)
			}
			raw := c.Body()
			if len(raw) == 0 {
				return next(c)
			}
			var r io.ReadCloser
			var err error
			if enc == "gzip" {
				r, err = gzip.NewReader(bytes.NewReader(raw))
				if err != nil {
					return vayu.Err(400, "invalid gzip body")
				}
			} else {
				r = flate.NewReader(bytes.NewReader(raw))
			}
			defer r.Close()
			limited := io.LimitReader(r, cfg.MaxBytes+1)
			out, err := io.ReadAll(limited)
			if err != nil {
				return vayu.Err(400, "corrupt compressed body")
			}
			if int64(len(out)) > cfg.MaxBytes {
				return vayu.Err(413, "decompressed body exceeds limit")
			}
			c.SetBody(out)
			c.SetRequestHeader("Content-Encoding", "")
			return next(c)
		}
	}
}
