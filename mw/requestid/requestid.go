package requestid

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

type Config struct {
	base.Config
	Header        string
	Generator     func() string
	TrustIncoming *bool // default false: incoming IDs are untrusted
	LocalsKey     string
	MaxLength     int // default 128; longer incoming IDs are replaced
	Validator     func(id string) bool
	GeneratorCtx  func(c vayu.Ctx) string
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
func Enabled(v bool) Option                { return func(c *Config) { c.Enabled = &v } }
func MaxLength(v int) Option               { return func(c *Config) { c.MaxLength = v } }
func Validator(v func(string) bool) Option { return func(c *Config) { c.Validator = v } }
func GeneratorCtx(v func(vayu.Ctx) string) Option {
	return func(c *Config) { c.GeneratorCtx = v }
}

// TrustIncomingBool is a convenience for TrustIncoming(base.BoolPtr(v)).
func TrustIncomingBool(v bool) Option { return func(c *Config) { c.TrustIncoming = &v } }

// RequestID sets/propagates X-Request-Id.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Header: "X-Request-Id", LocalsKey: "request_id", TrustIncoming: base.BoolPtr(false), MaxLength: 128}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			id := ""
			if cfg.TrustIncoming != nil && *cfg.TrustIncoming {
				id = c.Get(cfg.Header)
				maxLen := cfg.MaxLength
				if maxLen <= 0 {
					maxLen = 128
				}
				if len(id) > maxLen || !validID(id) ||
					(cfg.Validator != nil && id != "" && !cfg.Validator(id)) {
					id = ""
				}
			}
			if id == "" {
				if cfg.GeneratorCtx != nil {
					id = cfg.GeneratorCtx(c)
				} else if cfg.Generator != nil {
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

func validID(id string) bool {
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if ch <= ' ' || ch == 0x7f {
			return false
		}
	}
	return true
}
