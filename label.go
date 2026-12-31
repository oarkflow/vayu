package vayu

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Kavach P3 — Labels: boundary information flow.
//
// Every value crossing a boundary (store, log, cache, egress, response)
// carries a Label{Tenant, Class, Purpose, Residency}. Sinks check the
// label against their clearance and fail closed; declassification is
// explicit, cap-gated, and ledger-recorded. Restricted data is
// structurally unloggable (redaction by label, not regex).
//
// Honest limit: labels stop accidental flow and expose deliberate flow at
// sinks. They do not stop malicious in-process code — that belongs to
// compartment tiers (T1/T2), not to a type wrapper.
//
// Lean-path invariant: opt-in only; nothing here runs on a route that did
// not ask for it.

// SinkKind is a boundary a labelled value may cross.
type SinkKind string

const (
	SinkLog      SinkKind = "log"
	SinkStore    SinkKind = "store"
	SinkEgress   SinkKind = "egress"
	SinkResponse SinkKind = "response"
	SinkCache    SinkKind = "cache"
)

var (
	ErrLabelSinkDenied     = errors.New("vayu: label forbids flow to this sink")
	ErrDeclassifyDenied    = errors.New("vayu: declassification denied")
	ErrLabelInvalid        = errors.New("vayu: invalid label")
	ErrLabelTenantMismatch = errors.New("vayu: label tenant mismatch")
)

// Validate reports whether the label is well-formed.
func (l Label) Validate() error {
	if l.Class > LabelRestricted {
		return fmt.Errorf("%w: class %d", ErrLabelInvalid, l.Class)
	}
	return nil
}

// AtLeast reports whether the label class is at least c.
func (l Label) AtLeast(c LabelClass) bool { return l.Class >= c }

// CheckSink decides whether data with this label may flow to a sink of
// the given kind cleared to sinkClearance. Fail-closed rules:
//
//   - unknown sink kind or invalid class: deny;
//   - log: only Public/Internal may be logged as-is. Confidential and
//     Restricted are unloggable regardless of clearance — use
//     RedactForLog, which is redaction by label, not regex;
//   - cache/store/egress/response: label class must be <= clearance
//     (so Restricted requires an explicitly Restricted-cleared sink).
func CheckSink(label Label, sinkClearance LabelClass, sinkKind SinkKind) error {
	if err := label.Validate(); err != nil {
		return err
	}
	if sinkClearance > LabelRestricted {
		return fmt.Errorf("%w: invalid sink clearance %d", ErrLabelSinkDenied, sinkClearance)
	}
	switch sinkKind {
	case SinkLog:
		if label.Class > LabelInternal {
			return fmt.Errorf("%w: %s data is unloggable (tenant %q); use RedactForLog",
				ErrLabelSinkDenied, label.Class, label.Tenant)
		}
		return nil
	case SinkStore, SinkEgress, SinkResponse, SinkCache:
		if label.Class > sinkClearance {
			return fmt.Errorf("%w: %s data (tenant %q) to %s sink cleared only to %s",
				ErrLabelSinkDenied, label.Class, label.Tenant, sinkKind, sinkClearance)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown sink kind %q", ErrLabelSinkDenied, sinkKind)
	}
}

// Sink describes a boundary with clearance and, optionally, the tenant /
// purpose / residency it is bound to.
type Sink struct {
	Kind      SinkKind
	Clearance LabelClass
	Tenant    string // if set, label tenant must match exactly
	Purpose   string // if set and label purpose set, must match
	Residency string // if set and label residency set, must match
}

// CheckSinkFor is CheckSink plus tenant/purpose/residency binding: data
// labelled for one tenant never flows to another tenant's sink, even at
// sufficient clearance.
func CheckSinkFor(label Label, sink Sink) error {
	if sink.Tenant != "" && label.Tenant != sink.Tenant {
		return fmt.Errorf("%w: label tenant %q to sink tenant %q (%s)",
			ErrLabelTenantMismatch, label.Tenant, sink.Tenant, sink.Kind)
	}
	if sink.Purpose != "" && label.Purpose != "" && label.Purpose != sink.Purpose {
		return fmt.Errorf("%w: purpose %q to sink purpose %q (%s)",
			ErrLabelSinkDenied, label.Purpose, sink.Purpose, sink.Kind)
	}
	if sink.Residency != "" && label.Residency != "" && label.Residency != sink.Residency {
		return fmt.Errorf("%w: residency %q to sink residency %q (%s)",
			ErrLabelSinkDenied, label.Residency, sink.Residency, sink.Kind)
	}
	return CheckSink(label, sink.Clearance, sink.Kind)
}

// MergeLabels joins two labels for a combined value: class is the max,
// tenant/purpose/residency must agree where both are set.
func MergeLabels(a, b Label) (Label, error) {
	out := a
	if b.Class > out.Class {
		out.Class = b.Class
	}
	merge := func(name, x, y string) (string, error) {
		if x == "" {
			return y, nil
		}
		if y == "" || x == y {
			return x, nil
		}
		return "", fmt.Errorf("%w: %s %q vs %q", ErrLabelTenantMismatch, name, x, y)
	}
	var err error
	if out.Tenant, err = merge("tenant", a.Tenant, b.Tenant); err != nil {
		return Label{}, err
	}
	if out.Purpose, err = merge("purpose", a.Purpose, b.Purpose); err != nil {
		return Label{}, err
	}
	if out.Residency, err = merge("residency", a.Residency, b.Residency); err != nil {
		return Label{}, err
	}
	return out, out.Validate()
}

// RedactForLog renders data for a log line according to its label:
// Public as-is; Internal as length+fingerprint (correlatable, not
// readable); Confidential/Restricted as class/tenant/length only — no
// content and no fingerprint, since a hash of low-entropy secrets is a
// confirmation oracle.
func RedactForLog(label Label, data []byte) string {
	switch {
	case label.Class == LabelPublic:
		return string(data)
	case label.Class == LabelInternal:
		return fmt.Sprintf("[internal tenant=%q len=%d fp=%s]", label.Tenant, len(data), fingerprint8(data))
	default:
		return fmt.Sprintf("[redacted class=%s tenant=%q len=%d]", label.Class, label.Tenant, len(data))
	}
}

func fingerprint8(data []byte) string {
	// FNV-1a; correlation only, not a security hash.
	var h uint64 = 14695981039346656037
	for _, c := range data {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return fmt.Sprintf("%08x", uint32(h>>32)^uint32(h))
}

// LabelledBytes is a byte value with its flow label. Formatting it
// (%v/%s/%q) and JSON-marshalling it are label-aware so an accidental
// log/encode of Confidential/Restricted data redacts or fails instead
// of leaking; reading .Data is the deliberate act.
type LabelledBytes struct {
	Label Label
	Data  []byte
}

// NewLabelledBytes copies data under label.
func NewLabelledBytes(label Label, data []byte) LabelledBytes {
	cp := make([]byte, len(data))
	copy(cp, data)
	return LabelledBytes{Label: label, Data: cp}
}

// CheckSink checks this value against a sink.
func (v LabelledBytes) CheckSink(sinkClearance LabelClass, sinkKind SinkKind) error {
	return CheckSink(v.Label, sinkClearance, sinkKind)
}

// RedactForLog renders this value safely for logs.
func (v LabelledBytes) RedactForLog() string { return RedactForLog(v.Label, v.Data) }

// String is label-aware: Confidential/Restricted never render content.
func (v LabelledBytes) String() string {
	if v.Label.Class >= LabelConfidential {
		return RedactForLog(v.Label, v.Data)
	}
	return string(v.Data)
}

// Format keeps %q/%s/%v from bypassing String's redaction.
func (v LabelledBytes) Format(f fmt.State, verb rune) {
	_, _ = f.Write([]byte(v.String()))
}

// MarshalJSON refuses to encode Confidential/Restricted values: a JSON
// sink is an egress/store boundary and must declassify explicitly first.
func (v LabelledBytes) MarshalJSON() ([]byte, error) {
	if err := CheckSink(v.Label, LabelInternal, SinkEgress); err != nil {
		return nil, err
	}
	return json.Marshal(string(v.Data))
}

// LabelledValue is LabelledBytes for arbitrary values.
type LabelledValue[T any] struct {
	Label Label
	Value T
}

// NewLabelledValue wraps value under label.
func NewLabelledValue[T any](label Label, value T) LabelledValue[T] {
	return LabelledValue[T]{Label: label, Value: value}
}

// CheckSink checks this value against a sink.
func (v LabelledValue[T]) CheckSink(sinkClearance LabelClass, sinkKind SinkKind) error {
	return CheckSink(v.Label, sinkClearance, sinkKind)
}

// RedactForLog renders this value safely for logs. Non-byte values are
// only rendered below Confidential.
func (v LabelledValue[T]) RedactForLog() string {
	if v.Label.Class >= LabelConfidential {
		return fmt.Sprintf("[redacted class=%s tenant=%q]", v.Label.Class, v.Label.Tenant)
	}
	if b, ok := any(v.Value).([]byte); ok {
		return RedactForLog(v.Label, b)
	}
	if s, ok := any(v.Value).(string); ok {
		return RedactForLog(v.Label, []byte(s))
	}
	return fmt.Sprintf("%v", v.Value)
}

// String is label-aware, like LabelledBytes.String.
func (v LabelledValue[T]) String() string { return v.RedactForLog() }

// ---------------------------------------------------------------------------
// Declassification: explicit, cap-gated, ledger-recorded.
//
// Cap coordination (W3, landed): Cap.Claims() returns effective claims
// and Cap.Consume(action, resource, tenant, amount, bytes) validates
// expiry/revocation/scope and spends one use. Declassify requires a
// minted cap whose action covers "data:declassify" (exact, "data:*" or
// "*"; an unconstrained empty action is NOT accepted here), bound to the
// label's tenant, with resource covering "declassify/<sink>" (unscoped
// or "*" resources also pass W3's Check). Mint declassify caps narrowly:
// action data:declassify, resource declassify/<sink>, tenant-bound,
// short expiry, small MaxUses.

// DeclassifyAction is the cap action required to declassify.
const DeclassifyAction = "data:declassify"

// DeclassifyOption configures Declassify.
type DeclassifyOption func(*declassifyConfig)

type declassifyConfig struct {
	sink          SecurityEventSink
	requireLedger bool
	actor         string
	now           func() time.Time
}

// WithDeclassifyEventSink records a "declassify" ledger event; if the
// append fails, declassification is refused (fail closed).
func WithDeclassifyEventSink(s SecurityEventSink) DeclassifyOption {
	return func(c *declassifyConfig) { c.sink = s }
}

// WithDeclassifyRequireLedger refuses declassification with no sink:
// an unrecorded downgrade is indistinguishable from a leak.
func WithDeclassifyRequireLedger(v bool) DeclassifyOption {
	return func(c *declassifyConfig) { c.requireLedger = v }
}

// WithDeclassifyActor sets the ledger actor (cap subject is used if unset).
func WithDeclassifyActor(actor string) DeclassifyOption {
	return func(c *declassifyConfig) { c.actor = actor }
}

func checkDeclassifyCap(cap Cap, label Label, toClass LabelClass, sink SinkKind, size int64, cfg *declassifyConfig) (CapClaims, error) {
	if err := label.Validate(); err != nil {
		return CapClaims{}, err
	}
	if toClass > LabelRestricted {
		return CapClaims{}, fmt.Errorf("%w: invalid target class %d", ErrDeclassifyDenied, toClass)
	}
	if toClass > label.Class {
		return CapClaims{}, fmt.Errorf("%w: declassify cannot raise class %s -> %s", ErrDeclassifyDenied, label.Class, toClass)
	}
	if cap.IsCanary() {
		// A canary cap presented anywhere is a high-fidelity alarm.
		if cfg.sink != nil {
			_ = cfg.sink.AppendSecurityEvent(SecurityEvent{
				Time: cfg.now(), Kind: "canary.present", Tenant: label.Tenant,
				Detail: map[string]string{"attempted_action": DeclassifyAction, "sink": string(sink)},
			})
		}
		return CapClaims{}, fmt.Errorf("%w: canary capability presented", ErrDeclassifyDenied)
	}
	claims := cap.Claims()
	switch claims.Action {
	case DeclassifyAction, "data:*", "*":
	default:
		return CapClaims{}, fmt.Errorf("%w: cap action %q does not cover %q", ErrDeclassifyDenied, claims.Action, DeclassifyAction)
	}
	if claims.Tenant == "" || claims.Tenant != label.Tenant {
		return CapClaims{}, fmt.Errorf("%w: cap tenant %q does not cover label tenant %q", ErrDeclassifyDenied, claims.Tenant, label.Tenant)
	}
	// The downgraded value must actually be allowed at the target sink
	// (e.g. declassifying to Confidential still cannot flow to a log).
	down := label
	down.Class = toClass
	if err := CheckSink(down, toClass, sink); err != nil {
		return CapClaims{}, err
	}
	if cfg.requireLedger && cfg.sink == nil {
		return CapClaims{}, fmt.Errorf("%w: ledger sink required", ErrDeclassifyDenied)
	}
	// Authoritative W3 validation (minted cap, expiry, revocation,
	// scope, ceilings) and spend one use: each downgrade is an
	// operation against the cap budget. If the ledger append then
	// fails, the use stays spent — fail closed.
	if err := cap.Consume(DeclassifyAction, "declassify/"+string(sink), label.Tenant, 0, size); err != nil {
		return CapClaims{}, fmt.Errorf("%w: %v", ErrDeclassifyDenied, err)
	}
	return claims, nil
}

func emitDeclassify(cfg *declassifyConfig, claims CapClaims, label Label, toClass LabelClass, sink SinkKind) error {
	if cfg.sink == nil {
		return nil
	}
	actor := cfg.actor
	if actor == "" {
		actor = claims.Subject
	}
	return cfg.sink.AppendSecurityEvent(SecurityEvent{
		Time: cfg.now(), Kind: "declassify", Actor: actor, Tenant: label.Tenant, Subject: claims.Subject,
		Detail: map[string]string{
			"from_class": label.Class.String(), "to_class": toClass.String(),
			"sink": string(sink), "cap_id": claims.ID, "purpose": label.Purpose,
		},
	})
}

func newDeclassifyConfig(opts []DeclassifyOption) *declassifyConfig {
	cfg := &declassifyConfig{now: time.Now}
	for _, o := range opts {
		o(cfg)
	}
	return cfg
}

// Declassify downgrades a labelled value to toClass for flow to sink,
// gated by a Cap with action "data:declassify" bound to the label's
// tenant. Without such a cap (including the zero Cap) it fails. The
// downgrade is ledger-recorded when a sink is configured, and refused
// if that append fails or if a ledger is required but absent.
func Declassify(cap Cap, value LabelledBytes, toClass LabelClass, sink SinkKind, opts ...DeclassifyOption) (LabelledBytes, error) {
	cfg := newDeclassifyConfig(opts)
	claims, err := checkDeclassifyCap(cap, value.Label, toClass, sink, int64(len(value.Data)), cfg)
	if err != nil {
		return LabelledBytes{}, err
	}
	if err := emitDeclassify(cfg, claims, value.Label, toClass, sink); err != nil {
		return LabelledBytes{}, fmt.Errorf("%w: ledger append failed: %v", ErrDeclassifyDenied, err)
	}
	out := NewLabelledBytes(value.Label, value.Data)
	out.Label.Class = toClass
	return out, nil
}

// DeclassifyValue is Declassify for LabelledValue[T].
func DeclassifyValue[T any](cap Cap, value LabelledValue[T], toClass LabelClass, sink SinkKind, opts ...DeclassifyOption) (LabelledValue[T], error) {
	cfg := newDeclassifyConfig(opts)
	claims, err := checkDeclassifyCap(cap, value.Label, toClass, sink, 0, cfg)
	if err != nil {
		return LabelledValue[T]{}, err
	}
	if err := emitDeclassify(cfg, claims, value.Label, toClass, sink); err != nil {
		return LabelledValue[T]{}, fmt.Errorf("%w: ledger append failed: %v", ErrDeclassifyDenied, err)
	}
	out := value
	out.Label.Class = toClass
	return out, nil
}
