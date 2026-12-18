package rewrite

import (
	"regexp"
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Rules  map[string]string
	Status int
}

type Option func(*Config)

func Rules(v map[string]string) Option     { return func(c *Config) { c.Rules = v } }
func Status(v int) Option                  { return func(c *Config) { c.Status = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

// Rewrite rewrites request path before routing downstream handlers.
func New(rules map[string]string, opts ...Option) vayu.Middleware {
	cfg := Config{Rules: rules}
	for _, o := range opts {
		o(&cfg)
	}
	rules = cfg.Rules
	type rule struct {
		re  *regexp.Regexp
		dst string
	}
	var compiled []rule
	for src, dst := range rules {
		if strings.Contains(src, "(") {
			compiled = append(compiled, rule{regexp.MustCompile("^" + src + "$"), dst})
		}
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			cc := c
			dst := ""
			if d, ok := rules[cc.Path()]; ok {
				dst = d
			} else {
				for _, r := range compiled {
					if r.re.MatchString(cc.Path()) {
						dst = r.re.ReplaceAllString(cc.Path(), r.dst)
						break
					}
				}
			}
			if dst != "" {
				if cfg.Status > 0 {
					return c.Redirect(dst, cfg.Status)
				}
				cc.SetPath(dst)
			}
			return next(c)
		}
	}
}
