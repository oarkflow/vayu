package bearer

import (
	"crypto/subtle"
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Tokens    []string
	Header    string
	Scheme    string
	Message   string
	Status    int
	Challenge string
	LocalsKey string
}

type Option func(*Config)

func Tokens(v []string) Option             { return func(c *Config) { c.Tokens = v } }
func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func Scheme(v string) Option               { return func(c *Config) { c.Scheme = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Status(v int) Option                  { return func(c *Config) { c.Status = v } }
func Challenge(v string) Option            { return func(c *Config) { c.Challenge = v } }
func LocalsKey(v string) Option            { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

func New(tokens ...string) vayu.Middleware {
	return NewWithConfig(Config{Tokens: tokens})
}

func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "Authorization"
	}
	scheme := cfg.Scheme
	if scheme == "" {
		scheme = "Bearer"
	}
	if scheme == "-" {
		scheme = ""
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	challenge := cfg.Challenge
	if challenge == "" {
		challenge = scheme
		if challenge == "" {
			challenge = "Bearer"
		}
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			got := c.Get(cfg.Header)
			if scheme != "" {
				got = strings.TrimPrefix(got, scheme+" ")
			}
			for _, t := range cfg.Tokens {
				if t == "" {
					continue
				}
				if subtle.ConstantTimeCompare([]byte(got), []byte(t)) == 1 {
					if cfg.LocalsKey != "" {
						c.Locals(cfg.LocalsKey, got)
					}
					return next(c)
				}
			}
			if challenge != "-" {
				c.Set("WWW-Authenticate", challenge)
			}
			return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message))
		}
	}
}
