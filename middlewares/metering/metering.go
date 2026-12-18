package metering

import (
	"sync"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	RequestsMetric string
	BytesMetric    string
}

type Option func(*Config)

func RequestsMetric(v string) Option         { return func(c *Config) { c.RequestsMetric = v } }
func BytesMetric(v string) Option            { return func(c *Config) { c.BytesMetric = v } }
func Skip(fn func(c vayu.Ctx) bool) Option   { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

type Meter struct {
	mu    sync.Mutex
	usage map[string]map[string]int64
}

func NewMeter() *Meter { return &Meter{usage: map[string]map[string]int64{}} }

func (m *Meter) Record(tenant, metric string, n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.usage[tenant] == nil {
		m.usage[tenant] = map[string]int64{}
	}
	m.usage[tenant][metric] += n
}

func (m *Meter) Usage(tenant string) map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int64{}
	for k, v := range m.usage[tenant] {
		out[k] = v
	}
	return out
}

var appMeters sync.Map

func MeterFor(a *vayu.App) *Meter {
	if v, ok := appMeters.Load(a); ok {
		return v.(*Meter)
	}
	m := NewMeter()
	appMeters.Store(a, m)
	return m
}

// MeteringMiddleware records per-tenant requests/bytes.
func New(a *vayu.App, tenantFn func(c vayu.Ctx) string, opts ...Option) vayu.Middleware {
	cfg := Config{RequestsMetric: "requests", BytesMetric: "bytes_out"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			err := next(c)
			tenant := ""
			if tenantFn != nil {
				tenant = tenantFn(c)
			}
			if cfg.RequestsMetric != "-" && cfg.RequestsMetric != "" {
				MeterFor(a).Record(tenant, cfg.RequestsMetric, 1)
			}
			if cfg.BytesMetric != "-" && cfg.BytesMetric != "" {
				MeterFor(a).Record(tenant, cfg.BytesMetric, int64(len(c.ResponseBody())))
			}
			return err
		}
	}
}
