package coalesce

import (
	"strings"
	"sync"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	KeyFn   func(c vayu.Ctx) string
	Methods []string
}

type Option func(*Config)

func KeyFn(v func(c vayu.Ctx) string) Option { return func(c *Config) { c.KeyFn = v } }
func Methods(v []string) Option              { return func(c *Config) { c.Methods = v } }
func Skip(fn func(c vayu.Ctx) bool) Option   { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// Coalesce deduplicates concurrent identical GETs (stampede protection).
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Methods: []string{"GET"}}
	for _, o := range opts {
		o(&cfg)
	}
	type call struct {
		done chan struct{}
		body []byte
		ct   string
	}
	var mu sync.Mutex
	inflight := map[string]*call{}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			methodOK := false
			for _, m := range cfg.Methods {
				if c.Method() == m {
					methodOK = true
				}
			}
			if !methodOK || cfg.Skipped(c) {
				return next(c)
			}
			key := c.Path()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			mu.Lock()
			if existing, ok := inflight[key]; ok {
				mu.Unlock()
				<-existing.done
				cc := c
				cc.SetContentType(existing.ct)
				cc.SetResponseBody(existing.body)
				return nil
			}
			cl := &call{done: make(chan struct{})}
			inflight[strings.Clone(key)] = cl
			mu.Unlock()
			err := next(c)
			cl.body = append([]byte{}, c.ResponseBody()...)
			cl.ct = c.ContentType()
			mu.Lock()
			delete(inflight, key)
			mu.Unlock()
			close(cl.done)
			return err
		}
	}
}
