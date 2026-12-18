package authz

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	oa "github.com/oarkflow/authz"
	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

// Config configures the github.com/oarkflow/authz Vayu adapter.
type Config struct {
	base.Config
	Engine               *oa.Engine
	DefaultTenant        string
	Message              string // default "forbidden: missing %s"
	Status               int    // default 403
	SubjectExtractor     func(req vayu.AuthzRequest) *oa.Subject
	ResourceExtractor    func(req vayu.AuthzRequest) *oa.Resource
	EnvironmentExtractor func(req vayu.AuthzRequest) *oa.Environment
}

// Option mutates Config.
type Option func(*Config)

func WithDefaultTenant(v string) Option { return func(c *Config) { c.DefaultTenant = v } }
func WithMessage(v string) Option       { return func(c *Config) { c.Message = v } }
func WithStatus(v int) Option           { return func(c *Config) { c.Status = v } }
func WithSkip(fn func(c vayu.Ctx) bool) Option {
	return func(c *Config) { c.Skip = fn }
}
func WithErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func WithEnabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }
func WithSubjectExtractor(fn func(req vayu.AuthzRequest) *oa.Subject) Option {
	return func(c *Config) { c.SubjectExtractor = fn }
}
func WithResourceExtractor(fn func(req vayu.AuthzRequest) *oa.Resource) Option {
	return func(c *Config) { c.ResourceExtractor = fn }
}
func WithEnvironmentExtractor(fn func(req vayu.AuthzRequest) *oa.Environment) Option {
	return func(c *Config) { c.EnvironmentExtractor = fn }
}

// Authorizer bridges github.com/oarkflow/authz to vayu.Authorizer.
type Authorizer struct {
	cfg Config
}

// New creates a Vayu Authorizer backed by a github.com/oarkflow/authz Engine.
func New(engine *oa.Engine, opts ...Option) *Authorizer {
	cfg := Config{
		Engine:  engine,
		Message: "forbidden: missing %s",
		Status:  403,
	}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Message == "" {
		cfg.Message = "forbidden: missing %s"
	}
	if cfg.Status == 0 {
		cfg.Status = 403
	}
	return &Authorizer{cfg: cfg}
}

// Engine returns the underlying github.com/oarkflow/authz Engine.
func (a *Authorizer) Engine() *oa.Engine {
	if a == nil {
		return nil
	}
	return a.cfg.Engine
}

// Authorize implements vayu.Authorizer.
func (a *Authorizer) Authorize(req vayu.AuthzRequest) (bool, error) {
	if a == nil || a.cfg.Engine == nil {
		return false, vayu.Err(500, "authz engine is not configured")
	}
	tenant := req.Tenant
	if tenant == "" {
		tenant = a.cfg.DefaultTenant
	}

	var subj *oa.Subject
	if a.cfg.SubjectExtractor != nil {
		subj = a.cfg.SubjectExtractor(req)
	} else {
		subj = &oa.Subject{
			ID:       req.Subject,
			Type:     "user",
			TenantID: tenant,
			Roles:    req.Roles,
			Attrs:    req.Attrs,
		}
		if subj.ID == "" && len(req.Roles) > 0 {
			subj.ID = "role:" + req.Roles[0]
		}
	}

	var res *oa.Resource
	if a.cfg.ResourceExtractor != nil {
		res = a.cfg.ResourceExtractor(req)
	} else {
		resType := req.Resource
		resID := "*"
		if resType == "" {
			resType = "route"
			if req.Ctx != nil {
				resID = req.Ctx.Path()
			}
		} else if idx := strings.IndexByte(resType, ':'); idx > 0 {
			resID = resType[idx+1:]
			resType = resType[:idx]
		}
		res = &oa.Resource{
			ID:       resID,
			Type:     resType,
			TenantID: tenant,
		}
	}

	var env *oa.Environment
	if a.cfg.EnvironmentExtractor != nil {
		env = a.cfg.EnvironmentExtractor(req)
	} else {
		var ip net.IP
		if req.Ctx != nil {
			ip = net.ParseIP(req.Ctx.IP())
		}
		env = &oa.Environment{
			Time:     time.Now(),
			IP:       ip,
			TenantID: tenant,
		}
	}

	action := req.Action
	if action == "" && req.Ctx != nil {
		action = req.Ctx.Method()
	}

	ctx := context.Background()
	if req.Ctx != nil && req.Ctx.Context() != nil {
		ctx = req.Ctx.Context()
	}
	decision, err := a.cfg.Engine.Authorize(ctx, subj, oa.Action(action), res, env)
	if err != nil {
		return false, err
	}
	return decision != nil && decision.Allowed, nil
}

// Middleware returns a Vayu middleware that checks either an explicit
// permission (e.g. "invoices:read") or the HTTP route ("route:<path>", method).
func (a *Authorizer) Middleware(perm ...string) vayu.Middleware {
	p := ""
	if len(perm) > 0 {
		p = perm[0]
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if a.cfg.Skipped(c) {
				return next(c)
			}
			req := vayu.BuildAuthzRequest(c, p)
			allowed, err := a.Authorize(req)
			if err != nil {
				return a.cfg.Fail(c, err)
			}
			if !allowed {
				label := p
				if label == "" {
					label = c.Method() + " " + c.Path()
				}
				msg := a.cfg.Message
				if strings.Contains(msg, "%s") {
					msg = fmt.Sprintf(msg, label)
				}
				return a.cfg.Fail(c, vayu.Err(a.cfg.Status, msg))
			}
			return next(c)
		}
	}
}
