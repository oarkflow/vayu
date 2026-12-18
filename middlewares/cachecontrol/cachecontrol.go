package cachecontrol

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Value  string
	Header string
}

type Option func(*Config)

func Value(v string) Option                { return func(c *Config) { c.Value = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option  { return func(c *Config) { c.Enabled = &v } }
func Header(v string) Option { return func(c *Config) { c.Header = v } }

func New(v string, opts ...Option) vayu.Middleware {
	cfg := Config{Value: v}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if !cfg.Skipped(c) {
				hdr := cfg.Header
				if hdr == "" {
					hdr = "Cache-Control"
				}
				c.Set(hdr, cfg.Value)
			}
			return next(c)
		}
	}
}

type NoCacheConfig struct {
	base.Config
	Value  string
	Header string
}

type NoCacheOption func(*NoCacheConfig)

func NoCacheValue(v string) NoCacheOption        { return func(c *NoCacheConfig) { c.Value = v } }
func NoCacheSkip(fn func(c vayu.Ctx) bool) NoCacheOption { return func(c *NoCacheConfig) { c.Skip = fn } }
func NoCacheErrorHandler(fn func(c vayu.Ctx, err error) error) NoCacheOption {
	return func(c *NoCacheConfig) { c.ErrorHandler = fn }
}
func NoCacheEnabled(v bool) NoCacheOption  { return func(c *NoCacheConfig) { c.Enabled = &v } }
func NoCacheHeader(v string) NoCacheOption { return func(c *NoCacheConfig) { c.Header = v } }

func NoCache(opts ...NoCacheOption) vayu.Middleware {
	cfg := NoCacheConfig{Value: "no-store, no-cache, must-revalidate", Header: "Cache-Control"}
	for _, o := range opts {
		o(&cfg)
	}
	return New(cfg.Value,
		Header(cfg.Header),
		Skip(cfg.Skip),
		ErrorHandler(cfg.ErrorHandler),
		func(c *Config) { c.Enabled = cfg.Enabled },
	)
}
