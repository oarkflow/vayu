package compress

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"sync"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	MinBytes             int
	Level                int
	Types                []string
	AcceptEncodingHeader string
	Encoding             string
}

type Option func(*Config)

func MinBytes(v int) Option                { return func(c *Config) { c.MinBytes = v } }
func Level(v int) Option                   { return func(c *Config) { c.Level = v } }
func Types(v []string) Option              { return func(c *Config) { c.Types = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option              { return func(c *Config) { c.Enabled = &v } }
func AcceptEncodingHeader(v string) Option { return func(c *Config) { c.AcceptEncodingHeader = v } }
func Encoding(v string) Option           { return func(c *Config) { c.Encoding = v } }

// Compress gzips buffered responses when the client accepts it.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{MinBytes: 1024, Level: gzip.DefaultCompression}
	for _, o := range opts {
		o(&cfg)
	}
	min := cfg.MinBytes
	acceptHeader := cfg.AcceptEncodingHeader
	if acceptHeader == "" {
		acceptHeader = "Accept-Encoding"
	}
	encoding := cfg.Encoding
	if encoding == "" {
		encoding = "gzip"
	}
	level := cfg.Level
	gzPool := &sync.Pool{
		New: func() any {
			gz, _ := gzip.NewWriterLevel(io.Discard, level)
			return gz
		},
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			cc := c
			if err := next(c); err != nil {
				return err
			}
			cc.MaterializeBody()
			if len(cfg.Types) > 0 {
				ct := cc.ContentType()
				ok := false
				for _, t := range cfg.Types {
					if strings.HasPrefix(ct, t) {
						ok = true
						break
					}
				}
				if !ok {
					return nil
				}
			}
			if cc.IsStreaming() || len(cc.ResponseBody()) < min ||
				!strings.Contains(c.Get(acceptHeader), encoding) ||
				cc.HasResponseHeader("Content-Encoding") {
				return nil
			}
			var buf bytes.Buffer
			gz := gzPool.Get().(*gzip.Writer)
			gz.Reset(&buf)
			_, _ = gz.Write(cc.ResponseBody())
			_ = gz.Close()
			gz.Reset(io.Discard)
			gzPool.Put(gz)
			cc.SetResponseBody(buf.Bytes())
			c.Set("Content-Encoding", encoding)
			c.Append("Vary", acceptHeader)
			return nil
		}
	}
}
