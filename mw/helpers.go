package mw

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"runtime"
	"strings"
	"sync"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

func boolPtr(b bool) *bool { return base.BoolPtr(b) }

// SBOM returns a CycloneDX-style software bill of materials.
func SBOM(a *vayu.App) vayu.Map {
	return vayu.Map{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"metadata": vayu.Map{"component": vayu.Map{
			"type": "application", "name": a.AppName(), "version": vayu.Version,
		}},
		"components": []vayu.Map{
			{"type": "library", "name": "github.com/oarkflow/vayu", "version": vayu.Version},
			{"type": "library", "name": "go", "version": runtime.Version()},
		},
		"dependencies": []vayu.Map{},
		"note":         "zero external dependencies",
	}
}

type FeatureFlags struct {
	mu    sync.RWMutex
	flags map[string]float64
}

func NewFeatureFlags() *FeatureFlags { return &FeatureFlags{flags: map[string]float64{}} }

func (f *FeatureFlags) Set(name string, rolloutPct float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flags[name] = rolloutPct
}

func (f *FeatureFlags) Enabled(name, userID string) bool {
	f.mu.RLock()
	pct, ok := f.flags[name]
	f.mu.RUnlock()
	if !ok {
		return false
	}
	if pct >= 100 {
		return true
	}
	h := 0
	for _, r := range userID + ":" + name {
		h = h*31 + int(r)
	}
	if h < 0 {
		h = -h
	}
	return float64(h%100) < pct
}

func Flags(a *vayu.App) *FeatureFlags {
	if v, ok := appFlags.Load(a); ok {
		return v.(*FeatureFlags)
	}
	f := NewFeatureFlags()
	appFlags.Store(a, f)
	return f
}

func RedactPII(s string) string {
	var b strings.Builder
	for _, field := range strings.Fields(s) {
		if strings.Contains(field, "@") && strings.Contains(field, ".") {
			parts := strings.SplitN(field, "@", 2)
			if len(parts[0]) > 1 {
				field = parts[0][:1] + "***@" + parts[1]
			}
		}
		digits := 0
		for _, r := range field {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		if digits >= 13 {
			field = "***" + field[len(field)-4:]
		}
		b.WriteString(field + " ")
	}
	return strings.TrimSpace(b.String())
}

// Deprecated: use vayu.HashPasswordPBKDF2. This now delegates to
// PBKDF2-HMAC-SHA256; the old iterated-SHA256 format is no longer minted.
func HashPassword(password string) string { return vayu.HashPasswordPBKDF2(password) }

// Deprecated: use vayu.CheckPasswordPBKDF2. Accepts current PBKDF2
// hashes and, only so existing accounts can log in and be migrated
// (see vayu.PasswordNeedsRehash), legacy iterated-SHA256 hashes.
func CheckPassword(password, stored string) bool {
	if strings.HasPrefix(stored, "pbkdf2$") {
		return vayu.CheckPasswordPBKDF2(password, stored)
	}
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	h := sha256.Sum256([]byte(parts[0] + password))
	for i := 0; i < 100000; i++ {
		h = sha256.Sum256(h[:])
	}
	expect, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(expect) != sha256.Size {
		return false
	}
	return hmac.Equal(h[:], expect)
}

func ValidateWorkflowInput(def *vayu.WorkflowDef, input vayu.Map) error {
	for _, field := range def.RequiredInputs {
		if _, ok := input[field]; !ok {
			return vayu.Err(422, "missing workflow input: "+field)
		}
	}
	return nil
}
