package vayu

import (
	"context"
	"time"
)

// Kavach shared contract types (v7.3.0). Workers implement behaviour in
// disjoint files against these types; the integrator wires Config/Ctx.
// Lean-path invariant: nothing here runs unless a route/app opts in.

// SecurityEvent is a structured ledger/audit event.
type SecurityEvent struct {
	Time    time.Time         `json:"time"`
	Kind    string            `json:"kind"` // cap.mint, cap.deny, declassify, key.shred, config.change, admin.action, manifest.widen, canary.present, egress.deny, ...
	Actor   string            `json:"actor,omitempty"`
	Tenant  string            `json:"tenant,omitempty"`
	Subject string            `json:"subject,omitempty"`
	Detail  map[string]string `json:"detail,omitempty"`
}

// SecurityEventSink receives security events (ledger, audit). Nil = dropped
// only where the caller explicitly allows; security-critical paths fail
// closed when a sink is required by config.
type SecurityEventSink interface {
	AppendSecurityEvent(ev SecurityEvent) error
}

// securitySink is the app-wide sink set via Config.Ledger (integrator wiring).
var _ = context.Background

// LabelClass is data classification, ordered.
type LabelClass uint8

const (
	LabelPublic LabelClass = iota
	LabelInternal
	LabelConfidential
	LabelRestricted
)

func (c LabelClass) String() string {
	switch c {
	case LabelPublic:
		return "public"
	case LabelInternal:
		return "internal"
	case LabelConfidential:
		return "confidential"
	case LabelRestricted:
		return "restricted"
	}
	return "unknown"
}

// Label governs where data may flow.
type Label struct {
	Tenant    string
	Class     LabelClass
	Purpose   string
	Residency string
}

// Cap is an opaque attenuated capability. Construct only by minting
// (CapIssuer.Mint / Cap.Attenuate); zero value grants nothing.
type Cap struct {
	token  string // wire form, empty for in-process-only caps
	claims CapClaims
	issuer *CapIssuer
	uses   *capUseCounter
	canary bool
}

// CapClaims is the verified, effective (post-attenuation) authority.
type CapClaims struct {
	ID         string
	Audience   string
	Tenant     string
	Resource   string // exact or prefix ending in /*
	Action     string
	ExpiresAt  time.Time
	NotBefore  time.Time
	MaxUses    int   // 0 = unlimited within expiry
	MaxBytes   int64 // 0 = unlimited
	MaxAmount  int64 // minor units, 0 = unlimited
	RatePerMin int   // 0 = unlimited
	SourcePin  string
	PoPThumb   string // proof-of-possession key thumbprint (base64url SHA-256 of SPKI)
	Purpose    string
	Epoch      uint64
	Subject    string
}

// CapSpec declares required/mintable authority for a route (manifest).
type CapSpec struct {
	Action     string
	Resource   string
	Tenant     string
	Audience   string
	MaxUses    int
	MaxBytes   int64
	MaxAmount  int64
	RatePerMin int
	TTL        time.Duration
	RequirePoP bool
	Purpose    string
}

// FetchReq is an egress request made under a Cap.
type FetchReq struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
	Timeout time.Duration
}

// FetchResp is an egress response.
type FetchResp struct {
	Status  int
	Headers map[string][]string
	Body    []byte
}

// Keyring wraps/unwraps data keys. Root key material never enters the
// app process for KMS/HSM implementations.
type Keyring interface {
	// WrapKey encrypts a DEK under the named KEK (tenant/subject scoped).
	WrapKey(ctx context.Context, kekID string, dek []byte) ([]byte, error)
	UnwrapKey(ctx context.Context, kekID string, wrapped []byte) ([]byte, error)
	// DestroyKey crypto-shreds a KEK: wrapped DEKs under it become unrecoverable.
	DestroyKey(ctx context.Context, kekID string) error
}
