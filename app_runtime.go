package vayu

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"time"
)

// TLSState returns the TLS connection state (client certificates etc.)
// or nil for plain HTTP. Set by TLS transports (H1/H2); H3 exposes
// peer certificates when available via the same field.
func (c *ctx) TLSState() *tls.ConnectionState { return c.tlsState }

// ClientCertificates returns verified/presented client certs, or nil.
func (c *ctx) ClientCertificates() []*x509.Certificate {
	if c.tlsState == nil {
		return nil
	}
	return c.tlsState.PeerCertificates
}

func (a *App) applySecureDefaults(c *ctx) {
	if !a.cfg.SecureByDefault {
		return
	}
	if !c.HasResponseHeader("X-Content-Type-Options") {
		c.Set("X-Content-Type-Options", "nosniff")
	}
	if !c.HasResponseHeader("X-Frame-Options") {
		c.Set("X-Frame-Options", "DENY")
	}
	if !c.HasResponseHeader("Referrer-Policy") {
		c.Set("Referrer-Policy", "no-referrer")
	}
	if !c.HasResponseHeader("Permissions-Policy") {
		c.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	}
}

func (a *App) hostAllowed(host string) bool {
	if len(a.cfg.AllowedHosts) == 0 {
		return true
	}
	h := strings.ToLower(stripPort(host))
	for _, pat := range a.cfg.AllowedHosts {
		p := strings.ToLower(stripPort(strings.TrimSpace(pat)))
		if p == "*" || p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") && strings.HasSuffix(h, p[1:]) && h != p[2:] {
			return true
		}
	}
	return false
}

// runWithHandlerTimeout enforces Config.HandlerTimeout if set.
func (a *App) runWithHandlerTimeout(c *ctx, h Handler) error {
	if a.cfg.HandlerTimeout <= 0 {
		return a.runHandler(c, h)
	}
	timeoutCtx := c.cloneForTimeout()
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- Err(500, "Internal Server Error")
			}
		}()
		done <- h(timeoutCtx)
	}()
	select {
	case err := <-done:
		c.syncFromTimeoutContext(timeoutCtx)
		return err
	case <-time.After(a.cfg.HandlerTimeout):
		c.abandoned = true
		return Err(504, "handler timeout")
	}
}

// runGlobal runs h wrapped in current global middleware (for
// 404/405/OPTIONS/custom handlers where no route chain exists).
func (a *App) runGlobal(c *ctx, h Handler) error {
	for i := len(a.middleware) - 1; i >= 0; i-- {
		h = a.middleware[i](h)
	}
	return a.runWithHandlerTimeout(c, h)
}
