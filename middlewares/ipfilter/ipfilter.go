package ipfilter

import (
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type AllowConfig struct {
	base.Config
	IPs     []string
	Message string
	Status  int
}

type AllowOption func(*AllowConfig)

func AllowIPs(v []string) AllowOption          { return func(c *AllowConfig) { c.IPs = v } }
func AllowMessage(v string) AllowOption        { return func(c *AllowConfig) { c.Message = v } }
func AllowSkip(fn func(c vayu.Ctx) bool) AllowOption { return func(c *AllowConfig) { c.Skip = fn } }
func AllowErrorHandler(fn func(c vayu.Ctx, err error) error) AllowOption {
	return func(c *AllowConfig) { c.ErrorHandler = fn }
}
func AllowEnabled(v bool) AllowOption { return func(c *AllowConfig) { c.Enabled = &v } }
func AllowStatus(v int) AllowOption   { return func(c *AllowConfig) { c.Status = v } }

func IPAllow(ips ...string) vayu.Middleware {
	return IPAllowWithConfig(AllowConfig{IPs: ips})
}

func IPAllowWithConfig(cfg AllowConfig, opts ...AllowOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	ips := cfg.IPs
	msg := cfg.Message
	if msg == "" {
		msg = "forbidden"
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
			for _, ip := range ips {
				if c.RemoteIP() == ip || strings.HasPrefix(c.RemoteIP(), ip) {
					return next(c)
				}
			}
			return cfg.Fail(c, vayu.Err(status, msg))
		}
	}
}

type DenyConfig struct {
	base.Config
	IPs     []string
	Message string
	Status  int
}

type DenyOption func(*DenyConfig)

func DenyIPs(v []string) DenyOption           { return func(c *DenyConfig) { c.IPs = v } }
func DenyMessage(v string) DenyOption         { return func(c *DenyConfig) { c.Message = v } }
func DenySkip(fn func(c vayu.Ctx) bool) DenyOption { return func(c *DenyConfig) { c.Skip = fn } }
func DenyErrorHandler(fn func(c vayu.Ctx, err error) error) DenyOption {
	return func(c *DenyConfig) { c.ErrorHandler = fn }
}
func DenyEnabled(v bool) DenyOption { return func(c *DenyConfig) { c.Enabled = &v } }
func DenyStatus(v int) DenyOption   { return func(c *DenyConfig) { c.Status = v } }

func IPDeny(ips ...string) vayu.Middleware {
	return IPDenyWithConfig(DenyConfig{IPs: ips})
}

func IPDenyWithConfig(cfg DenyConfig, opts ...DenyOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	ips := cfg.IPs
	msg := cfg.Message
	if msg == "" {
		msg = "forbidden"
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
			for _, ip := range ips {
				if c.RemoteIP() == ip || strings.HasPrefix(c.RemoteIP(), ip) {
					return cfg.Fail(c, vayu.Err(status, msg))
				}
			}
			return next(c)
		}
	}
}
