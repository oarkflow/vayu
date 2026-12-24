package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/url"

	"github.com/oarkflow/vayu"
)

func PKCEPair() (verifier, challenge string) {
	raw := make([]byte, 32)
	rand.Read(raw)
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
	return authEndpoint + "?" + q.Encode()
}

// MountOIDCDiscovery serves /.well-known/openid-configuration.
func MountOIDCDiscovery(a *vayu.App, issuer string) *vayu.App {
	a.Get("/.well-known/openid-configuration", func(c vayu.Ctx) error {
		return c.JSONMap(vayu.Map{
			"issuer":                           issuer,
			"authorization_endpoint":           issuer + "/oauth/authorize",
			"token_endpoint":                   issuer + "/oauth/token",
			"userinfo_endpoint":                issuer + "/oauth/userinfo",
			"jwks_uri":                         issuer + "/.well-known/jwks.json",
			"response_types_supported":         []string{"code"},
			"grant_types_supported":            []string{"authorization_code", "refresh_token", "client_credentials"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	return a
}
