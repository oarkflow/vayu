package vayu

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// ACME client (RFC 8555, http-01 challenge) written on the standard
// library: account registration, order, challenge fulfilment via a
// built-in route, CSR finalization, certificate download. Point
// DirectoryURL at Let's Encrypt staging first; production issuance
// requires a public domain pointing at this server on port 80.
// NOTE: not yet validated against a live CA in this build's test suite
// (JWS signing, thumbprint and challenge serving are unit-tested).

// ACMEConfig configures certificate issuance.
type ACMEConfig struct {
	DirectoryURL string // default Let's Encrypt production
	Email        string
	Domains      []string
	// AccountKey is generated if nil (persist it yourself to reuse).
	AccountKey *ecdsa.PrivateKey
	// Egress overrides the default policy (deny-private, pinned IPs).
	// CA-returned URLs (order/authz/cert) go through the same plane,
	// so a compromised/mitm directory cannot bounce the client to
	// internal addresses. Set AllowPrivate only for a local test CA.
	Egress *EgressPolicy
	// CertKeyType selects the certificate key: "" or "ecdsa" (default,
	// P-256 — Kavach preference: smaller, faster, TLS 1.3-native) or
	// "rsa" (2048-bit, only for legacy clients that cannot do ECDSA).
	CertKeyType string
}

type acmeClient struct {
	cfg     ACMEConfig
	key     *ecdsa.PrivateKey
	nonce   string
	account string // account URL (kid)
	dir     map[string]string
	http    *http.Client
	tokens  map[string]string // http-01 token -> key authorization
	mu      sync.Mutex
}

const letsEncryptProd = "https://acme-v02.api.letsencrypt.org/directory"
const letsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"

// ACMEStagingDirectory is the Let's Encrypt staging directory URL.
const ACMEStagingDirectory = letsEncryptStaging

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// acmeThumbprint computes the JWK thumbprint (RFC 7638) for an EC key.
func acmeThumbprint(key *ecdsa.PrivateKey) string {
	x := key.PublicKey.X.Bytes()
	y := key.PublicKey.Y.Bytes()
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	copy(xb[32-len(x):], x)
	copy(yb[32-len(y):], y)
	jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, b64(xb), b64(yb))
	sum := sha256.Sum256([]byte(jwk))
	return b64(sum[:])
}

func (ac *acmeClient) jwk() map[string]any {
	x := ac.key.PublicKey.X.Bytes()
	y := ac.key.PublicKey.Y.Bytes()
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	copy(xb[32-len(x):], x)
	copy(yb[32-len(y):], y)
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64(xb), "y": b64(yb)}
}

// signJWS creates a flattened JWS for an ACME POST.
func (ac *acmeClient) signJWS(url string, payload []byte) ([]byte, error) {
	protected := map[string]any{"alg": "ES256", "nonce": ac.nonce, "url": url}
	if ac.account != "" {
		protected["kid"] = ac.account
	} else {
		protected["jwk"] = ac.jwk()
	}
	pb, _ := json.Marshal(protected)
	signingInput := b64(pb) + "." + b64(payload)
	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, ac.key, hash[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	rb, sb := r.Bytes(), s.Bytes()
	copy(sig[32-len(rb):32], rb)
	copy(sig[64-len(sb):], sb)
	body, _ := json.Marshal(map[string]any{
		"protected": b64(pb),
		"payload":   b64(payload),
		"signature": b64(sig),
	})
	return body, nil
}

func (ac *acmeClient) post(url string, payload any) (int, http.Header, []byte, error) {
	var payloadBytes []byte
	if payload != nil {
		payloadBytes, _ = json.Marshal(payload)
	}
	// Retry once on badNonce.
	for attempt := 0; attempt < 2; attempt++ {
		body, err := ac.signJWS(url, payloadBytes)
		if err != nil {
			return 0, nil, nil, err
		}
		req, err := http.NewRequest("POST", url, bytes.NewReader(body))
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := ac.http.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if n := resp.Header.Get("Replay-Nonce"); n != "" {
			ac.nonce = n
		}
		if resp.StatusCode >= 400 && strings.Contains(string(data), "badNonce") && attempt == 0 {
			continue
		}
		return resp.StatusCode, resp.Header, data, nil
	}
	return 0, nil, nil, fmt.Errorf("vayu acme: nonce retry exhausted")
}

func (ac *acmeClient) fetchDirectory() error {
	resp, err := ac.http.Get(ac.cfg.DirectoryURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&ac.dir); err != nil {
		return err
	}
	// Initial nonce.
	nresp, err := ac.http.Head(ac.dir["newNonce"])
	if err != nil {
		return err
	}
	nresp.Body.Close()
	ac.nonce = nresp.Header.Get("Replay-Nonce")
	return nil
}

// ACMEChallengeHandler serves http-01 challenge tokens. Mount it on a
// port-80 app: app.Get("/.well-known/acme-challenge/*token", handler).
func (a *App) ACMEChallengeHandler() Handler {
	return func(c Ctx) error {
		token := c.Params("token")
		if a.acme == nil {
			return Err(404, "no acme in progress")
		}
		a.acme.mu.Lock()
		ka, ok := a.acme.tokens[token]
		a.acme.mu.Unlock()
		if !ok {
			return Err(404, "unknown challenge token")
		}
		return c.SendString(ka)
	}
}

// ObtainCertificate runs the full ACME http-01 flow and returns a TLS
// certificate. The challenge route must be reachable on port 80 for
// each domain (mount ACMEChallengeHandler on your port-80 app first).
func (a *App) ObtainCertificate(cfg ACMEConfig) (tls.Certificate, error) {
	if cfg.DirectoryURL == "" {
		cfg.DirectoryURL = letsEncryptProd
	}
	if len(cfg.Domains) == 0 {
		return tls.Certificate{}, fmt.Errorf("vayu acme: no domains")
	}
	key := cfg.AccountKey
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
	}
	policy := EgressPolicy{Timeout: 30 * time.Second}
	if cfg.Egress != nil {
		policy = *cfg.Egress
	} else if lp := policyForConfiguredURL(cfg.DirectoryURL); lp.AllowPrivate {
		policy.AllowPrivate = true // operator literally configured a local CA
	}
	ac := &acmeClient{cfg: cfg, key: key, http: policy.HTTPClient(),
		tokens: map[string]string{}}
	a.acme = ac
	if err := ac.fetchDirectory(); err != nil {
		return tls.Certificate{}, fmt.Errorf("vayu acme directory: %w", err)
	}
	// Account.
	acctPayload := map[string]any{"termsOfServiceAgreed": true}
	if cfg.Email != "" {
		acctPayload["contact"] = []string{"mailto:" + cfg.Email}
	}
	status, hdr, data, err := ac.post(ac.dir["newAccount"], acctPayload)
	if err != nil || status >= 400 {
		return tls.Certificate{}, fmt.Errorf("vayu acme account: %d %s %v", status, data, err)
	}
	ac.account = hdr.Get("Location")
	// Order.
	var identifiers []map[string]string
	for _, d := range cfg.Domains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": d})
	}
	status, hdr, data, err = ac.post(ac.dir["newOrder"],
		map[string]any{"identifiers": identifiers})
	if err != nil || status >= 400 {
		return tls.Certificate{}, fmt.Errorf("vayu acme order: %d %s %v", status, data, err)
	}
	orderURL := hdr.Get("Location")
	var order struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	if err := json.Unmarshal(data, &order); err != nil {
		return tls.Certificate{}, err
	}
	thumb := acmeThumbprint(key)
	for _, authzURL := range order.Authorizations {
		_, _, adata, err := ac.post(authzURL, nil)
		if err != nil {
			return tls.Certificate{}, err
		}
		var authz struct {
			Status     string `json:"status"`
			Challenges []struct {
				Type  string `json:"type"`
				URL   string `json:"url"`
				Token string `json:"token"`
			} `json:"challenges"`
		}
		if err := json.Unmarshal(adata, &authz); err != nil {
			return tls.Certificate{}, err
		}
		if authz.Status == "valid" {
			continue
		}
		var chalURL string
		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				chalURL = ch.URL
				ac.mu.Lock()
				ac.tokens[ch.Token] = ch.Token + "." + thumb
				ac.mu.Unlock()
			}
		}
		if chalURL == "" {
			return tls.Certificate{}, fmt.Errorf("vayu acme: no http-01 challenge offered")
		}
		if status, _, data, err := ac.post(chalURL, map[string]any{}); err != nil || status >= 400 {
			return tls.Certificate{}, fmt.Errorf("vayu acme challenge: %d %s %v", status, data, err)
		}
		// Poll authorization.
		for i := 0; i < 30; i++ {
			time.Sleep(2 * time.Second)
			_, _, adata, err := ac.post(authzURL, nil)
			if err != nil {
				return tls.Certificate{}, err
			}
			_ = json.Unmarshal(adata, &authz)
			if authz.Status == "valid" {
				break
			}
			if authz.Status == "invalid" {
				return tls.Certificate{}, fmt.Errorf("vayu acme: authorization invalid: %s", adata)
			}
		}
		if authz.Status != "valid" {
			return tls.Certificate{}, fmt.Errorf("vayu acme: authorization timed out")
		}
	}
	// Finalize with CSR. ECDSA P-256 cert key by default (Kavach P2);
	// RSA only when explicitly requested for legacy clients.
	var certKey crypto.Signer
	var keyPEM []byte
	switch cfg.CertKeyType {
	case "", "ecdsa":
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		certKey = ecKey
		der, err := x509.MarshalECPrivateKey(ecKey)
		if err != nil {
			return tls.Certificate{}, err
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	case "rsa":
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return tls.Certificate{}, err
		}
		certKey = rsaKey
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	default:
		return tls.Certificate{}, fmt.Errorf("vayu acme: unknown CertKeyType %q", cfg.CertKeyType)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cfg.Domains[0]},
		DNSNames: cfg.Domains,
	}, certKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	status, _, data, err = ac.post(order.Finalize,
		map[string]any{"csr": b64(csrDER)})
	if err != nil || status >= 400 {
		return tls.Certificate{}, fmt.Errorf("vayu acme finalize: %d %s %v", status, data, err)
	}
	// Poll order until certificate issued.
	for i := 0; i < 30; i++ {
		_, _, odata, err := ac.post(orderURL, nil)
		if err != nil {
			return tls.Certificate{}, err
		}
		_ = json.Unmarshal(odata, &order)
		if order.Status == "valid" && order.Certificate != "" {
			break
		}
		if order.Status == "invalid" {
			return tls.Certificate{}, fmt.Errorf("vayu acme: order invalid: %s", odata)
		}
		time.Sleep(2 * time.Second)
	}
	if order.Certificate == "" {
		return tls.Certificate{}, fmt.Errorf("vayu acme: certificate not issued in time")
	}
	_, _, certPEM, err := ac.post(order.Certificate, nil)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

var _ crypto.Signer
var _ = big.NewInt
