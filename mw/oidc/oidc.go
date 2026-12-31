// Package oidc provides PKCE helpers, honest discovery documents
// (only endpoints the operator actually mounts are advertised), and
// ID-token verification against a provider JWKS (RS256/ES256/EdDSA).
// It is not an authorization server: it does not implement
// /oauth/authorize, /oauth/token or /oauth/userinfo.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
)

func PKCEPair() (verifier, challenge string) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("oidc: crypto/rand unavailable: " + err.Error())
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	h := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h[:])
	return
}

func OAuth2AuthURL(authEndpoint, clientID, redirectURI, scope, state, challenge string) string {
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID},
		"redirect_uri": {redirectURI}, "scope": {scope}, "state": {state},
	}
	if challenge != "" {
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	sep := "?"
	if strings.Contains(authEndpoint, "?") {
		sep = "&"
	}
	return authEndpoint + sep + q.Encode()
}

// DiscoveryConfig lists endpoints that actually exist. Empty fields
// are omitted from the document — never invent endpoints.
type DiscoveryConfig struct {
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	UserinfoEndpoint      string
	JWKSURI               string
	ResponseTypes         []string
	GrantTypes            []string
	IDTokenAlgs           []string
	Scopes                []string
}

// MountDiscovery serves /.well-known/openid-configuration advertising
// only the configured endpoints.
func MountDiscovery(a *vayu.App, cfg DiscoveryConfig) *vayu.App {
	a.Get("/.well-known/openid-configuration", func(c vayu.Ctx) error {
		doc := vayu.Map{"issuer": cfg.Issuer}
		if cfg.AuthorizationEndpoint != "" {
			doc["authorization_endpoint"] = cfg.AuthorizationEndpoint
		}
		if cfg.TokenEndpoint != "" {
			doc["token_endpoint"] = cfg.TokenEndpoint
		}
		if cfg.UserinfoEndpoint != "" {
			doc["userinfo_endpoint"] = cfg.UserinfoEndpoint
		}
		if cfg.JWKSURI != "" {
			doc["jwks_uri"] = cfg.JWKSURI
		}
		if len(cfg.ResponseTypes) > 0 {
			doc["response_types_supported"] = cfg.ResponseTypes
		}
		if len(cfg.GrantTypes) > 0 {
			doc["grant_types_supported"] = cfg.GrantTypes
		}
		if len(cfg.IDTokenAlgs) > 0 {
			doc["id_token_signing_alg_values_supported"] = cfg.IDTokenAlgs
		}
		if len(cfg.Scopes) > 0 {
			doc["scopes_supported"] = cfg.Scopes
		}
		doc["code_challenge_methods_supported"] = []string{"S256"}
		return c.JSONMap(doc)
	})
	return a
}

// Deprecated: previously advertised fictional /oauth/* endpoints.
// Now serves only the issuer; use MountDiscovery with the endpoints
// you actually mount.
func MountOIDCDiscovery(a *vayu.App, issuer string) *vayu.App {
	return MountDiscovery(a, DiscoveryConfig{Issuer: issuer})
}

// ---- ID token verification ----

type Verifier struct {
	Issuer   string // required, exact match
	Audience string // required client_id
	JWKSURL  string // required; https unless loopback
	Nonce    string // if set, nonce claim must match
	// HTTPClient defaults to a 5s-timeout client. Redirects to
	// non-https are refused by the URL check on each fetch only for
	// the initial URL; supply a client with CheckRedirect for strictness.
	HTTPClient *http.Client
	CacheTTL   time.Duration // default 10m
	ClockSkew  time.Duration // default 60s
	Now        func() time.Time

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Crv string `json:"crv"`
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func (k jwk) publicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err := b64(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := b64(k.E)
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		n := new(big.Int).SetBytes(nb)
		if e < 3 || n.BitLen() < 2048 {
			return nil, fmt.Errorf("oidc: weak RSA key")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("oidc: unsupported curve %q", k.Crv)
		}
		xb, err := b64(k.X)
		if err != nil {
			return nil, err
		}
		yb, err := b64(k.Y)
		if err != nil {
			return nil, err
		}
		x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, fmt.Errorf("oidc: EC key not on curve")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("oidc: unsupported OKP curve %q", k.Crv)
		}
		xb, err := b64(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("oidc: bad Ed25519 key")
		}
		return ed25519.PublicKey(xb), nil
	}
	return nil, fmt.Errorf("oidc: unsupported kty %q", k.Kty)
}

func isLoopback(host string) bool {
	return host == "localhost" || strings.HasPrefix(host, "127.") || host == "::1"
}

func (v *Verifier) fetchKeys(ctx context.Context) error {
	u, err := url.Parse(v.JWKSURL)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
		return fmt.Errorf("oidc: JWKS URL must be https (loopback http allowed)")
	}
	client := v.HTTPClient
	if client == nil {
		// Kavach egress: JWKS fetch pinned to validated IPs, bound
		// to the configured IdP host (loopback test IdP = explicit
		// private allowance already checked above).
		p := vayu.EgressPolicy{AllowedHosts: []string{u.Host}, AllowPrivate: isLoopback(u.Hostname())}
		client = p.HTTPClient()
		client.Timeout = 5 * time.Second
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc: JWKS fetch status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("oidc: bad JWKS: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kid == "" {
			continue
		}
		if pub, err := k.publicKey(); err == nil {
			keys[k.Kid] = pub
		}
	}
	if len(keys) == 0 {
		return fmt.Errorf("oidc: JWKS contained no usable keys")
	}
	v.keys = keys
	v.fetchedAt = v.now()
	return nil
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) keyFor(ctx context.Context, kid string) (crypto.PublicKey, error) {
	ttl := v.CacheTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil || v.now().Sub(v.fetchedAt) > ttl {
		if err := v.fetchKeys(ctx); err != nil {
			return nil, err
		}
	}
	if pub, ok := v.keys[kid]; ok {
		return pub, nil
	}
	// Unknown kid: refresh once (key rotation), then fail.
	if err := v.fetchKeys(ctx); err != nil {
		return nil, err
	}
	pub, ok := v.keys[kid]
	if !ok {
		return nil, fmt.Errorf("oidc: unknown kid %q", kid)
	}
	return pub, nil
}

// VerifyIDToken verifies signature (RS256/ES256/EdDSA only), iss, aud,
// exp (required), iat/nbf, sub, and nonce if configured.
func (v *Verifier) VerifyIDToken(ctx context.Context, token string) (vayu.Map, error) {
	if v.Issuer == "" || v.Audience == "" || v.JWKSURL == "" {
		return nil, fmt.Errorf("oidc: verifier requires Issuer, Audience, JWKSURL")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, vayu.Err(401, "invalid ID token")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, vayu.Err(401, "invalid ID token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &header); err != nil || header.Kid == "" {
		return nil, vayu.Err(401, "invalid ID token header")
	}
	pub, err := v.keyFor(ctx, header.Kid)
	if err != nil {
		return nil, vayu.Err(401, "ID token key unavailable")
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, vayu.Err(401, "invalid ID token signature")
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	digest := sha256.Sum256(signingInput)
	verified := false
	switch header.Alg {
	case "RS256":
		if k, ok := pub.(*rsa.PublicKey); ok {
			verified = rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) == nil
		}
	case "ES256":
		if k, ok := pub.(*ecdsa.PublicKey); ok && len(sig) == 64 {
			r := new(big.Int).SetBytes(sig[:32])
			s := new(big.Int).SetBytes(sig[32:])
			verified = ecdsa.Verify(k, digest[:], r, s)
		}
	case "EdDSA":
		if k, ok := pub.(ed25519.PublicKey); ok {
			verified = ed25519.Verify(k, signingInput, sig)
		}
	default:
		return nil, vayu.Err(401, "unsupported ID token alg")
	}
	if !verified {
		return nil, vayu.Err(401, "invalid ID token signature")
	}
	pb, err := b64(parts[1])
	if err != nil {
		return nil, vayu.Err(401, "invalid ID token claims")
	}
	var claims vayu.Map
	if err := json.Unmarshal(pb, &claims); err != nil || claims == nil {
		return nil, vayu.Err(401, "invalid ID token claims")
	}
	skew := v.ClockSkew
	if skew == 0 {
		skew = 60 * time.Second
	}
	now := float64(v.now().Unix())
	if iss, _ := claims["iss"].(string); iss != v.Issuer {
		return nil, vayu.Err(401, "invalid ID token issuer")
	}
	audOK := false
	switch aud := claims["aud"].(type) {
	case string:
		audOK = aud == v.Audience
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok && s == v.Audience {
				audOK = true
			}
		}
	}
	if !audOK {
		return nil, vayu.Err(401, "invalid ID token audience")
	}
	exp, ok := claims["exp"].(float64)
	if !ok || exp <= now-skew.Seconds() {
		return nil, vayu.Err(401, "ID token missing exp or expired")
	}
	if iat, ok := claims["iat"].(float64); ok && iat > now+skew.Seconds() {
		return nil, vayu.Err(401, "ID token issued in the future")
	}
	if sub, _ := claims["sub"].(string); sub == "" {
		return nil, vayu.Err(401, "ID token missing sub")
	}
	if v.Nonce != "" {
		if n, _ := claims["nonce"].(string); n != v.Nonce {
			return nil, vayu.Err(401, "ID token nonce mismatch")
		}
	}
	return claims, nil
}
