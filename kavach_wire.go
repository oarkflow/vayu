package vayu

import (
	"errors"
	"time"
)

// Kavach integrator wiring: Config surfaces (Caps/Keyring/Ledger/Egress in
// vayu.go Config) and Ctx capability access. Opt-in only: routes that never
// call these run the lean path unchanged.

// Cap returns the capability stored by Require/ExchangeIdentity for this
// request, optionally asserting it covers action. Zero Cap (Valid()==false)
// when absent or not covering action.
func (c *ctx) Cap(action string) Cap {
	v := c.Ext(CapExtKey)
	capv, ok := v.(Cap)
	if !ok || !capv.Valid() {
		return Cap{}
	}
	if action != "" {
		// Action-coverage assertion only: Require already consumed a
		// use, so re-running Check would reject max_uses=1 caps here.
		cl := capv.Claims()
		if cl.Action != action && !(len(cl.Action) > 2 && cl.Action[len(cl.Action)-2:] == ":*" &&
			len(action) > len(cl.Action)-1 && action[:len(cl.Action)-1] == cl.Action[:len(cl.Action)-1]) {
			return Cap{}
		}
	}
	return capv
}

// Fetch performs an egress request under cap through the app egress policy
// (Config.Egress, else deny-private default). The cap must be valid and
// cover its own action/resource/tenant; one use is consumed. The egress
// policy independently enforces host allowlist + SSRF pinning, so a cap
// alone can never reach a non-manifest host when AllowedHosts is set.
func (c *ctx) Fetch(capv Cap, req FetchReq) (FetchResp, error) {
	if !capv.Valid() {
		return FetchResp{}, errors.New("vayu: Fetch requires a valid capability")
	}
	cl := capv.Claims()
	if err := capv.Consume(cl.Action, cl.Resource, cl.Tenant, 0, int64(len(req.Body))); err != nil {
		return FetchResp{}, err
	}
	policy := EgressPolicy{}
	if c.app != nil && c.app.cfg.Egress != nil {
		policy = *c.app.cfg.Egress
	}
	if policy.Sink == nil && c.app != nil {
		policy.Sink = c.app.cfg.Ledger
	}
	return Fetch(c.Context(), policy, req)
}

// Caps returns the app cap config (may be nil).
func (a *App) Caps() *CapConfig { return a.cfg.Caps }

// Keyring returns the app keyring (may be nil).
func (a *App) Keyring() Keyring { return a.cfg.Keyring }

// Ledger returns the app security-event sink (may be nil).
func (a *App) Ledger() SecurityEventSink { return a.cfg.Ledger }

// EgressPolicy returns the app egress policy (deny-private zero value if unset).
func (a *App) EgressPolicy() EgressPolicy {
	if a.cfg.Egress != nil {
		return *a.cfg.Egress
	}
	return EgressPolicy{}
}

// EmitSecurityEvent appends to the configured ledger sink, if any.
func (a *App) EmitSecurityEvent(kind, actor, tenant, subject string, detail map[string]string) error {
	if a.cfg.Ledger == nil {
		return nil
	}
	return a.cfg.Ledger.AppendSecurityEvent(SecurityEvent{
		Time: time.Now(), Kind: kind, Actor: actor, Tenant: tenant, Subject: subject, Detail: detail,
	})
}
