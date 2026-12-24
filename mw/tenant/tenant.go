package tenant

import "github.com/oarkflow/vayu"

type Config struct {
	Header    string
	Query     string
	LocalsKey string
	Required  bool
	Skip      func(c vayu.Ctx) bool
	Enabled   *bool
}

type Option func(*Config)

func Header(h string) Option   { return func(c *Config) { c.Header = h } }
func Query(q string) Option    { return func(c *Config) { c.Query = q } }
func Required(req bool) Option { return func(c *Config) { c.Required = req } }
func Enabled(v bool) Option    { return func(c *Config) { c.Enabled = &v } }

// Tenant extracts the tenant identifier into c.Locals("tenant", id).
func New(opts ...Option) vayu.Middleware {
	cfg := Config{
		Header:    "X-Tenant-ID",
		Query:     "tenant",
		LocalsKey: "tenant",
	}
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
			id := c.Get(cfg.Header)
			if id == "" && cfg.Query != "" {
				id = c.Query(cfg.Query)
			}
			if id == "" && cfg.Required {
				return vayu.Err(400, "missing tenant identifier")
			}
			if id != "" {
				c.Locals(cfg.LocalsKey, id)
			}
			return next(c)
		}
	}
}
