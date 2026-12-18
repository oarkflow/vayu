package botguard

import (
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Blocklist []string
	Message   string
	Header    string
	Status    int
}

type Option func(*Config)

func Blocklist(v []string) Option          { return func(c *Config) { c.Blocklist = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option   { return func(c *Config) { c.Enabled = &v } }
func Header(v string) Option  { return func(c *Config) { c.Header = v } }
func Status(v int) Option     { return func(c *Config) { c.Status = v } }

// BotGuard blocks requests matching known scanner/bot User-Agents.
func New(opts ...Option) vayu.Middleware {
	cfg := Config{Blocklist: []string{"sqlmap", "nikto", "nmap", "masscan", "zgrab", "dirbuster"}, Message: "blocked", Header: "User-Agent", Status: 403}
	for _, o := range opts {
		o(&cfg)
	}
	bad := cfg.Blocklist
	header := cfg.Header
	if header == "" {
		header = "User-Agent"
	}
	status := cfg.Status
	if status == 0 {
		status = 403
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			ua := strings.ToLower(c.Get(header))
			for _, b := range bad {
				if strings.Contains(ua, b) {
					return cfg.Fail(c, vayu.Err(status, cfg.Message))
				}
			}
			return next(c)
		}
	}
}
