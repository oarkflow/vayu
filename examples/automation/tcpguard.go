package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oarkflow/tcpguard"
	"github.com/oarkflow/vayu"
)

const defaultTCPGuardBCL = `pack "vayu-automation-tcpguard" {
  version "1.0.0"
  mode enforce
}

guard "vayu-automation" {
  mode enforce
  version "2026.12.18"
}

rule "block-oversized-order" {
  name "Block high-value order exceeding business limit"
  status active
  priority 950
  trigger { on request.received }
  when { business.amount greater_than 10000 }
  risk { base 90 max 100 }
  severity { critical when risk.score greater_or_equal 90 }
  actions { critical { run block } }
}

rule "block-sanctioned-country" {
  name "Block requests from sanctioned country"
  status active
  priority 940
  trigger { on request.received }
  when { network.country_code in ["KP", "IR"] }
  risk { base 95 max 100 }
  severity { critical when risk.score greater_or_equal 90 }
  actions { critical { run block } }
}
`

type oarkTCPGuard struct {
	guard *tcpguard.Guard
}

func newOarkTCPGuard(baseDir string) vayu.TCPGuard {
	ctx := context.Background()
	bclPath := os.Getenv("VAYU_TCPGUARD_FILE")
	if bclPath == "" {
		bclPath = filepath.Join(baseDir, "rules", "tcpguard.bcl")
	}
	var bundle tcpguard.Bundle
	var err error
	if _, statErr := os.Stat(bclPath); statErr == nil {
		bundle, err = tcpguard.LoadTCPGuardBundleFile(ctx, bclPath)
	} else {
		bundle, err = tcpguard.ParseTCPGuardBundle([]byte(defaultTCPGuardBCL))
	}
	if err != nil {
		log.Fatalf("load tcpguard bundle: %v", err)
	}
	g, err := tcpguard.New(
		tcpguard.WithBundle(bundle),
		tcpguard.WithMode(tcpguard.Enforce),
	)
	if err != nil {
		log.Fatalf("init tcpguard: %v", err)
	}
	return &oarkTCPGuard{guard: g}
}

func (o *oarkTCPGuard) Evaluate(ctx context.Context, req vayu.TCPGuardRequest) (vayu.TCPGuardDecision, error) {
	hdrs := req.Headers
	if hdrs == nil {
		hdrs = map[string]string{}
	}
	qry := req.Query
	if qry == nil {
		qry = map[string]string{}
	}
	facts := map[string]any{}
	for k, v := range req.Facts {
		facts[k] = v
	}
	sec := &tcpguard.Context{
		Request: tcpguard.RequestContext{
			ID:          req.RequestID,
			Path:        req.Path,
			Method:      req.Method,
			Headers:     hdrs,
			Query:       qry,
			BodySize:    req.BodySize,
			ContentType: req.ContentType,
			UserAgent:   req.UserAgent,
			Params:      map[string]string{},
		},
		Network: tcpguard.NetworkContext{
			IP:          req.IP,
			CountryCode: strings.ToUpper(req.Country),
			Country:     strings.ToUpper(req.Country),
		},
		Identity: tcpguard.IdentityContext{
			ID:     req.UserID,
			Tenant: req.TenantID,
			Attrs:  map[string]any{},
		},
		Tenant: tcpguard.TenantContext{
			ID:       req.TenantID,
			Metadata: map[string]any{},
		},
		Business: tcpguard.BusinessContext{
			Action: req.Action,
			Entity: req.Entity,
			Amount: req.Amount,
		},
		Security: map[string]any{},
		Rate:     map[string]any{},
		Extra:    map[string]any{},
		Facts:    facts,
	}
	ev := tcpguard.Event{
		Type:      "request.received",
		Source:    "vayu",
		At:        time.Now(),
		Fields:    map[string]any{},
		RequestID: req.RequestID,
	}
	dec := o.guard.Evaluate(ctx, ev, sec)
	status := 200
	if !dec.Allowed {
		if strings.EqualFold(string(dec.Effect), "throttle") {
			status = 429
		} else {
			status = 403
		}
	}
	return vayu.TCPGuardDecision{
		Effect:       string(dec.Effect),
		Allowed:      dec.Allowed,
		Status:       status,
		RiskScore:    dec.Risk.Score,
		Reason:       dec.Explanation,
		MatchedRules: dec.MatchedRules,
	}, nil
}
