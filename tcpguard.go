package vayu

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TCPGuardRequest carries network, HTTP, identity, tenant, and business facts
// evaluated by an interchangeable TCPGuard policy engine.
type TCPGuardRequest struct {
	Method      string
	Path        string
	IP          string
	UserAgent   string
	ContentType string
	RequestID   string
	Headers     map[string]string
	Query       map[string]string
	BodySize    int64
	UserID      string
	TenantID    string
	SessionID   string
	Action      string
	Entity      string
	Amount      float64
	Country     string
	Facts       map[string]any
}

// TCPGuardDecision is the enforcement outcome returned by a TCPGuard engine.
type TCPGuardDecision struct {
	Effect       string
	Allowed      bool
	Status       int
	RiskScore    float64
	Reason       string
	MatchedRules []string
	Headers      map[string]string
}

// TCPGuard is the interchangeable application-security and business-rule guard.
type TCPGuard interface {
	Evaluate(ctx context.Context, req TCPGuardRequest) (TCPGuardDecision, error)
}

// TCPGuardFunc adapts a plain function into a TCPGuard.
type TCPGuardFunc func(ctx context.Context, req TCPGuardRequest) (TCPGuardDecision, error)

func (f TCPGuardFunc) Evaluate(ctx context.Context, req TCPGuardRequest) (TCPGuardDecision, error) {
	return f(ctx, req)
}

// TCPGuardBusinessRule defines a business or security rule for BuiltinTCPGuard.
type TCPGuardBusinessRule struct {
	Name      string
	Effect    string // "block", "throttle", "monitor", "allow"
	Status    int
	Reason    string
	RiskScore float64
	Match     func(req TCPGuardRequest) bool
}

// BuiltinTCPGuardConfig configures Vayu's zero-dependency BuiltinTCPGuard.
type BuiltinTCPGuardConfig struct {
	BlockedIPs       []string
	AllowedIPs       []string
	BlockedCountries []string
	MaxBodyBytes     int64
	MaxAmount        float64
	RateLimitPerMin  int
	BusinessRules    []TCPGuardBusinessRule
}

// BuiltinTCPGuard is Vayu's zero-dependency default TCPGuard implementation.
type BuiltinTCPGuard struct {
	cfg        BuiltinTCPGuardConfig
	blockedIPs map[string]bool
	allowedIPs map[string]bool
	countries  map[string]bool
	mu         sync.Mutex
	rates      map[string]rateBucket
}

type rateBucket struct {
	count int
	reset time.Time
}

// NewBuiltinTCPGuard creates a zero-dependency TCPGuard with optional config.
func NewBuiltinTCPGuard(cfg ...BuiltinTCPGuardConfig) *BuiltinTCPGuard {
	var c BuiltinTCPGuardConfig
	if len(cfg) > 0 {
		c = cfg[0]
	}
	g := &BuiltinTCPGuard{
		cfg:        c,
		blockedIPs: make(map[string]bool, len(c.BlockedIPs)),
		allowedIPs: make(map[string]bool, len(c.AllowedIPs)),
		countries:  make(map[string]bool, len(c.BlockedCountries)),
		rates:      make(map[string]rateBucket),
	}
	for _, ip := range c.BlockedIPs {
		g.blockedIPs[strings.TrimSpace(ip)] = true
	}
	for _, ip := range c.AllowedIPs {
		g.allowedIPs[strings.TrimSpace(ip)] = true
	}
	for _, cc := range c.BlockedCountries {
		g.countries[strings.ToUpper(strings.TrimSpace(cc))] = true
	}
	return g
}

// Evaluate applies built-in network, protocol, rate, and business rules.
func (g *BuiltinTCPGuard) Evaluate(_ context.Context, req TCPGuardRequest) (TCPGuardDecision, error) {
	if len(g.allowedIPs) > 0 && !g.allowedIPs[req.IP] {
		return TCPGuardDecision{
			Effect:       "block",
			Allowed:      false,
			Status:       403,
			RiskScore:    90,
			Reason:       "ip not in allowlist",
			MatchedRules: []string{"ip-allowlist"},
		}, nil
	}
	if g.blockedIPs[req.IP] {
		return TCPGuardDecision{
			Effect:       "block",
			Allowed:      false,
			Status:       403,
			RiskScore:    95,
			Reason:       "ip blocked",
			MatchedRules: []string{"ip-blocklist"},
		}, nil
	}
	if strings.Contains(req.Path, "..") {
		return TCPGuardDecision{
			Effect:       "block",
			Allowed:      false,
			Status:       403,
			RiskScore:    90,
			Reason:       "path traversal blocked",
			MatchedRules: []string{"path-traversal"},
		}, nil
	}
	if g.cfg.MaxBodyBytes > 0 && req.BodySize > g.cfg.MaxBodyBytes {
		return TCPGuardDecision{
			Effect:       "block",
			Allowed:      false,
			Status:       413,
			RiskScore:    75,
			Reason:       "payload exceeds max body size",
			MatchedRules: []string{"max-body-bytes"},
		}, nil
	}
	if cc := strings.ToUpper(strings.TrimSpace(req.Country)); cc != "" && g.countries[cc] {
		return TCPGuardDecision{
			Effect:       "block",
			Allowed:      false,
			Status:       403,
			RiskScore:    85,
			Reason:       "country blocked by policy",
			MatchedRules: []string{"blocked-country"},
		}, nil
	}
	if g.cfg.MaxAmount > 0 && req.Amount > g.cfg.MaxAmount {
		return TCPGuardDecision{
			Effect:       "block",
			Allowed:      false,
			Status:       403,
			RiskScore:    80,
			Reason:       fmt.Sprintf("amount %.2f exceeds business limit %.2f", req.Amount, g.cfg.MaxAmount),
			MatchedRules: []string{"business-max-amount"},
		}, nil
	}
	if g.cfg.RateLimitPerMin > 0 && req.IP != "" {
		now := time.Now()
		g.mu.Lock()
		b := g.rates[req.IP]
		if now.After(b.reset) {
			b = rateBucket{count: 0, reset: now.Add(time.Minute)}
		}
		b.count++
		g.rates[req.IP] = b
		exceeded := b.count > g.cfg.RateLimitPerMin
		g.mu.Unlock()
		if exceeded {
			return TCPGuardDecision{
				Effect:       "throttle",
				Allowed:      false,
				Status:       429,
				RiskScore:    70,
				Reason:       "rate limit exceeded",
				MatchedRules: []string{"rate-limit"},
			}, nil
		}
	}

	var matched []string
	var maxRisk float64
	for _, r := range g.cfg.BusinessRules {
		if r.Match == nil || !r.Match(req) {
			continue
		}
		matched = append(matched, r.Name)
		if r.RiskScore > maxRisk {
			maxRisk = r.RiskScore
		}
		eff := strings.ToLower(r.Effect)
		if eff == "" {
			eff = "block"
		}
		if eff != "allow" && eff != "monitor" {
			st := r.Status
			if st == 0 {
				if eff == "throttle" {
					st = 429
				} else {
					st = 403
				}
			}
			return TCPGuardDecision{
				Effect:       eff,
				Allowed:      false,
				Status:       st,
				RiskScore:    maxRisk,
				Reason:       r.Reason,
				MatchedRules: matched,
			}, nil
		}
	}

	return TCPGuardDecision{
		Effect:       "allow",
		Allowed:      true,
		Status:       200,
		RiskScore:    maxRisk,
		MatchedRules: matched,
	}, nil
}

type tcpGuardHolder struct {
	guard TCPGuard
}

// SetTCPGuard configures the server's interchangeable TCPGuard engine.
func (a *App) SetTCPGuard(g TCPGuard) *App {
	if a == nil {
		return nil
	}
	a.tcpGuard.Store(&tcpGuardHolder{guard: g})
	return a
}

// TCPGuard returns the configured TCPGuard, initializing BuiltinTCPGuard by default.
func (a *App) TCPGuard() TCPGuard {
	if a == nil {
		return NewBuiltinTCPGuard()
	}
	if h := a.tcpGuard.Load(); h != nil && h.guard != nil {
		return h.guard
	}
	g := NewBuiltinTCPGuard()
	if a.tcpGuard.CompareAndSwap(nil, &tcpGuardHolder{guard: g}) {
		return g
	}
	if h := a.tcpGuard.Load(); h != nil && h.guard != nil {
		return h.guard
	}
	return g
}

// TCPGuardMiddleware enforces the App's interchangeable TCPGuard on incoming requests.
func (a *App) TCPGuardMiddleware(customizers ...func(*TCPGuardRequest, Ctx)) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			hdrs := make(map[string]string)
			for k, vs := range c.Headers() {
				if len(vs) > 0 {
					hdrs[k] = vs[0]
				}
			}
			req := TCPGuardRequest{
				Method:      c.Method(),
				Path:        c.Path(),
				IP:          c.IP(),
				UserAgent:   c.Get("User-Agent"),
				ContentType: c.ContentType(),
				RequestID:   c.Get("X-Request-ID"),
				Headers:     hdrs,
				BodySize:    int64(len(c.Body())),
				UserID:      c.Get("X-User-ID"),
				TenantID:    c.Get("X-Tenant-ID"),
				SessionID:   c.Get("X-Session-ID"),
				Country:     c.Get("X-Country"),
			}
			if req.Country == "" {
				req.Country = c.Get("CF-IPCountry")
			}
			if data, ok := c.JSONData().(map[string]any); ok {
				req.Facts = data
				if amt, ok := data["amount"].(float64); ok {
					req.Amount = amt
				}
				if uid, ok := data["user_id"].(string); ok && req.UserID == "" {
					req.UserID = uid
				}
				if cust, ok := data["customer"].(string); ok && req.UserID == "" {
					req.UserID = cust
				}
				if tid, ok := data["tenant_id"].(string); ok && req.TenantID == "" {
					req.TenantID = tid
				}
				if cc, ok := data["country"].(string); ok && req.Country == "" {
					req.Country = cc
				}
			}
			for _, fn := range customizers {
				if fn != nil {
					fn(&req, c)
				}
			}

			dec, err := a.TCPGuard().Evaluate(c.Context(), req)
			if err != nil {
				return Err(500, "tcpguard evaluation failed: "+err.Error())
			}
			if dec.Effect != "" {
				c.Set("X-TCPGuard-Decision", dec.Effect)
			}
			if dec.RiskScore > 0 {
				c.Set("X-TCPGuard-Risk", strconv.FormatFloat(dec.RiskScore, 'f', 1, 64))
			}
			for k, v := range dec.Headers {
				c.Set(k, v)
			}
			if !dec.Allowed {
				st := dec.Status
				if st == 0 {
					if dec.Effect == "throttle" {
						st = 429
					} else {
						st = 403
					}
				}
				c.Status(st)
				return c.JSON(Map{
					"error":         "blocked by tcpguard",
					"effect":        dec.Effect,
					"reason":        dec.Reason,
					"risk_score":    dec.RiskScore,
					"matched_rules": dec.MatchedRules,
				})
			}
			return next(c)
		}
	}
}
