package staticprecompressed

import (
	"mime"
	"path/filepath"
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type Config struct {
	base.Config
	AcceptEncodingHeader string
	Encodings            map[string]string
}

type Option func(*Config)

func AcceptEncodingHeader(v string) Option { return func(c *Config) { c.AcceptEncodingHeader = v } }
func Encodings(v map[string]string) Option { return func(c *Config) { c.Encodings = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// New serves precompressed variants (file.br / file.gz) when the
// client accepts them, falling back to the plain file. Both paths
// go through vayu.ServeContainedFile: App.Static-grade containment,
// dotfile rejection and symlink-escape checks apply to the variant
// and the fallback alike. Encoding suffixes must be plain suffixes
// (".br"), never path segments.
func New(a *vayu.App, prefix, dir string, opts ...Option) {
	cfg := Config{AcceptEncodingHeader: "Accept-Encoding",
		Encodings: map[string]string{"br": ".br", "gzip": ".gz"}}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.AcceptEncodingHeader == "" {
		cfg.AcceptEncodingHeader = "Accept-Encoding"
	}
	names := []string{"br", "gzip"}
	for name := range cfg.Encodings {
		if name != "br" && name != "gzip" {
			names = append(names, name)
		}
	}
	prefix = "/" + strings.Trim(prefix, "/")
	a.Get(prefix+"/*wildcard", func(c vayu.Ctx) error {
		rel := c.Params("wildcard")
		if !cfg.Skipped(c) {
			accept := c.Get(cfg.AcceptEncodingHeader)
			for _, name := range names {
				ext, ok := cfg.Encodings[name]
				if !ok || !strings.Contains(accept, name) || !validSuffix(ext) {
					continue
				}
				if !vayu.ContainedFileExists(dir, rel+ext) {
					continue
				}
				c.Set("Content-Encoding", name)
				c.Set("Vary", cfg.AcceptEncodingHeader)
				return vayu.ServeContainedFileAs(c, dir, rel+ext,
					mime.TypeByExtension(filepath.Ext(rel)))
			}
		}
		return vayu.ServeContainedFile(c, dir, rel)
	})
}

func validSuffix(ext string) bool {
	return strings.HasPrefix(ext, ".") && !strings.ContainsAny(ext, `/\`)
}
