package cors

import (
	"fmt"
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Origins         []string
	Methods         string
	Headers         string
	ExposedHeaders  string
	Credentials     bool
	MaxAge          int
	PreflightStatus int
}

type Option func(*Config)

func Origins(v []string) Option            { return func(c *Config) { c.Origins = v } }
func Methods(v string) Option              { return func(c *Config) { c.Methods = v } }
func Headers(v string) Option              { return func(c *Config) { c.Headers = v } }
func ExposedHeaders(v string) Option       { return func(c *Config) { c.ExposedHeaders = v } }
func Credentials(v bool) Option            { return func(c *Config) { c.Credentials = v } }
func MaxAge(v int) Option                  { return func(c *Config) { c.MaxAge = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option         { return func(c *Config) { c.Enabled = &v } }
func PreflightStatus(v int) Option  { return func(c *Config) { c.PreflightStatus = v } }

// CORS adds permissive-by-default CORS headers and answers preflight.
func New(origins ...string) vayu.Middleware {
	return NewWithConfig(Config{Origins: origins})
}

// CORSWithConfig is the fully configurable CORS middleware.
func NewWithConfig(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	allow := "*"
	if len(cfg.Origins) > 0 {
		allow = strings.Join(cfg.Origins, ", ")
	}
	methods := cfg.Methods
	if methods == "" {
		methods = "GET, POST, PUT, PATCH, DELETE, OPTIONS, QUERY, EXCHANGE"
	}
	headers := cfg.Headers
	if headers == "" {
		headers = "Content-Type, Authorization, X-Api-Key, X-Request-Id"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			c.Set("Access-Control-Allow-Origin", allow)
			c.Set("Access-Control-Allow-Methods", methods)
			c.Set("Access-Control-Allow-Headers", headers)
			if cfg.ExposedHeaders != "" {
				c.Set("Access-Control-Expose-Headers", cfg.ExposedHeaders)
			}
			if cfg.Credentials {
				c.Set("Access-Control-Allow-Credentials", "true")
			}
			if cfg.MaxAge > 0 {
				c.Set("Access-Control-Max-Age", fmt.Sprint(cfg.MaxAge))
			}
			if c.Method() == "OPTIONS" && c.Get("Access-Control-Request-Method") != "" {
				status := cfg.PreflightStatus
				if status == 0 {
					status = 204
				}
				c.Status(status)
				return nil
			}
			return next(c)
		}
	}
}
