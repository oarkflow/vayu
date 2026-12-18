package requestid

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Header        string
	Generator     func() string
	TrustIncoming *bool
	LocalsKey     string
}

type Option func(*Config)

func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func Generator(v func() string) Option     { return func(c *Config) { c.Generator = v } }
func TrustIncoming(v *bool) Option         { return func(c *Config) { c.TrustIncoming = v } }
func LocalsKey(v string) Option            { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// RequestID sets/propagates X-Request-Id.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Header: "X-Request-Id", LocalsKey: "request_id", TrustIncoming: base.BoolPtr(true)}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			id := ""
			if cfg.TrustIncoming == nil || *cfg.TrustIncoming {
				id = c.Get(cfg.Header)
			}
			if id == "" {
				if cfg.Generator != nil {
					id = cfg.Generator()
				} else {
					var b [16]byte
					_, _ = rand.Read(b[:])
					id = hex.EncodeToString(b[:])
				}
			}
			c.Locals(cfg.LocalsKey, id)
			c.SetRequestHeader(cfg.Header, id)
			c.Set(cfg.Header, id)
			return next(c)
		}
	}
}
