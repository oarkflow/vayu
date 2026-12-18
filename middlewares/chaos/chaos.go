package chaos

import (
	"math/rand"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Latency   time.Duration
	ErrorRate float64
	Message   string
	Status    int
}

type Option func(*Config)

func Latency(v time.Duration) Option       { return func(c *Config) { c.Latency = v } }
func ErrorRate(v float64) Option           { return func(c *Config) { c.ErrorRate = v } }
func Message(v string) Option              { return func(c *Config) { c.Message = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }
func Status(v int) Option   { return func(c *Config) { c.Status = v } }

// Chaos injects latency/errors in staging (fault injection).
func New(latency time.Duration, errorRate float64, opts ...Option) vayu.Middleware {
	cfg := Config{Latency: latency, ErrorRate: errorRate, Message: "chaos injected failure", Status: 503}
	for _, o := range opts {
		o(&cfg)
	}
	latency, errorRate = cfg.Latency, cfg.ErrorRate
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			if latency > 0 {
				time.Sleep(latency)
			}
			if errorRate > 0 && rand.Float64() < errorRate {
				return cfg.Fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}
