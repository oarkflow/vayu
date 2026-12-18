package authfunc

import (
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Validate  func(c vayu.Ctx) bool
	Message   string
	Status    int
	Challenge string
}

type Option func(*Config)

func Validate(v func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Validate = v } }
func Message(v string) Option                 { return func(c *Config) { c.Message = v } }
func Status(v int) Option                     { return func(c *Config) { c.Status = v } }
func Challenge(v string) Option               { return func(c *Config) { c.Challenge = v } }
func Skip(fn func(c vayu.Ctx) bool) Option    { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

func New(validate func(c vayu.Ctx) bool) vayu.Middleware {
	return NewWithConfig(Config{Validate: validate})
}

func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	challenge := cfg.Challenge
	if challenge == "" {
		challenge = "Bearer"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			if cfg.Validate == nil || !cfg.Validate(c) {
				if challenge != "-" {
					c.Set("WWW-Authenticate", challenge)
				}
				return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			return next(c)
		}
	}
}
