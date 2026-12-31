package vayu

// Kavach P5 privacy surfaces. All opt-in; nothing here is on the lean
// path unless an app mounts it.
//
// Honest labels (what is / is not implemented):
//   - DBSC: a simplified Device Bound Session Credentials subset
//     (registration + challenge refresh + short-lived bound cookie,
//     ES256 device key). It does NOT implement the full DBSC wire
//     protocol (Sec-Session-* headers / session instructions JSON), and
//     browser support for DBSC is limited (Chromium-only, evolving);
//     a real browser will not speak this JSON subset unmodified.
//   - Passkey attestation: formats "none", "packed" (ES256 self- and
//     x5c-attestation) and "fido-u2f" are parsed and verified. Other
//     formats (tpm, android-key, android-safetynet, apple) are
//     rejected as unsupported, never silently accepted.
//   - Privacy Pass: RSA blind signatures with the RFC 9474
//     RSABSSA-SHA384-PSS profile math (PSS/SHA-384, MGF1-SHA384, salt
//     48, randomized preparation). The token envelope here is a Vayu
//     JSON form, NOT the RFC 9578 wire token type; do not claim
//     interop with other Privacy Pass issuers/origins.
//   - OHTTP: HPKE (DHKEM-X25519/HKDF-SHA256/AES-128-GCM via stdlib
//     crypto/hpke) with RFC 9458-style header/info binding, but a
//     Vayu-defined length-prefixed message encoding in place of
//     RFC 9292 Binary HTTP. Relay/gateway separation is real; wire
//     interop with RFC 9458 peers is NOT claimed.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

func kavachRandom(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func kavachB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func kavachUnB64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
}

// ================= DBSC (simplified subset) =================

// DBSCConfig configures a DBSCManager. Secret is required (cookie MAC).
type DBSCConfig struct {
	Secret       []byte        // HMAC key for bound cookies; >= 32 bytes
	CookieName   string        // default "__Host-vayu-dbsc"
	CookieTTL    time.Duration // default 10m (short-lived by design)
	ChallengeTTL time.Duration // default 2m
	Secure       bool          // Secure cookie attribute; default true via NewDBSCManager unless explicitly disabled with DBSCInsecureCookies
	insecure     bool
	Sink         SecurityEventSink // optional ledger/audit sink
}

// DBSCOption configures a DBSCManager (config-func style).
type DBSCOption func(*DBSCConfig)

func WithDBSCCookieTTL(d time.Duration) DBSCOption {
	return func(c *DBSCConfig) { c.CookieTTL = d }
}

// DBSCInsecureCookies drops the Secure attribute (local dev/tests only).
func DBSCInsecureCookies() DBSCOption { return func(c *DBSCConfig) { c.insecure = true } }

// DBSCSessionBinding is the server-side record binding a session to a
// device public key.
type DBSCSessionBinding struct {
	SessionID        string
	UserID           string
	DeviceThumbprint string // base64url SHA-256 of SPKI
	CreatedAt        time.Time
	ExpiresAt        time.Time // current cookie expiry
	RefreshCount     int
}

type dbscSession struct {
	binding   DBSCSessionBinding
	pub       *ecdsa.PublicKey
	challenge string
	chalExp   time.Time
}

// DBSCManager implements registration + refresh for device-bound
// sessions. Safe for concurrent use.
type DBSCManager struct {
	mu       sync.Mutex
	cfg      DBSCConfig
	sessions map[string]*dbscSession
}

func NewDBSCManager(cfg DBSCConfig, opts ...DBSCOption) (*DBSCManager, error) {
	for _, o := range opts {
		o(&cfg)
	}
	if len(cfg.Secret) < 32 {
		return nil, errors.New("vayu: DBSC secret must be at least 32 bytes")
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "__Host-vayu-dbsc"
	}
	if cfg.CookieTTL <= 0 {
		cfg.CookieTTL = 10 * time.Minute
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = 2 * time.Minute
	}
	if !cfg.insecure {
		cfg.Secure = true
	}
	return &DBSCManager{cfg: cfg, sessions: map[string]*dbscSession{}}, nil
}

func dbscThumbprint(pub *ecdsa.PublicKey) string {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(spki)
	return kavachB64(h[:])
}

// DBSCRegistration is returned by Register: the session id, the first
// refresh challenge, and the bound cookie value to set.
type DBSCRegistration struct {
	SessionID string    `json:"session_id"`
	Challenge string    `json:"challenge"`
	Cookie    string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Register binds a new session to an ES256 device public key.
func (m *DBSCManager) Register(userID string, devicePub *ecdsa.PublicKey) (*DBSCRegistration, error) {
	if userID == "" || devicePub == nil || devicePub.Curve != elliptic.P256() {
		return nil, errors.New("vayu: DBSC registration requires a user id and P-256 device key")
	}
	idRaw, err := kavachRandom(32)
	if err != nil {
		return nil, err
	}
	chalRaw, err := kavachRandom(32)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s := &dbscSession{
		pub:       devicePub,
		challenge: kavachB64(chalRaw),
		chalExp:   now.Add(m.cfg.ChallengeTTL),
	}
	s.binding = DBSCSessionBinding{
		SessionID:        kavachB64(idRaw),
		UserID:           userID,
		DeviceThumbprint: dbscThumbprint(devicePub),
		CreatedAt:        now,
		ExpiresAt:        now.Add(m.cfg.CookieTTL),
	}
	m.mu.Lock()
	m.pruneLocked(now)
	if len(m.sessions) >= 100000 {
		m.mu.Unlock()
		return nil, errors.New("vayu: DBSC session capacity reached")
	}
	m.sessions[s.binding.SessionID] = s
	m.mu.Unlock()
	m.emit("dbsc.register", userID, s.binding.SessionID)
	return &DBSCRegistration{
		SessionID: s.binding.SessionID,
		Challenge: s.challenge,
		Cookie:    m.cookieValue(s),
		ExpiresAt: s.binding.ExpiresAt,
	}, nil
}

func (m *DBSCManager) pruneLocked(now time.Time) {
	for id, s := range m.sessions {
		if now.After(s.binding.ExpiresAt.Add(m.cfg.ChallengeTTL)) {
			delete(m.sessions, id)
		}
	}
}

func (m *DBSCManager) cookieValue(s *dbscSession) string {
	exp := s.binding.ExpiresAt.Unix()
	mac := hmac.New(sha256.New, m.cfg.Secret)
	fmt.Fprintf(mac, "vayu-dbsc-cookie-v1|%s|%d|%s", s.binding.SessionID, exp, s.binding.DeviceThumbprint)
	return s.binding.SessionID + "." + strconv.FormatInt(exp, 10) + "." + kavachB64(mac.Sum(nil))
}

// ValidateCookie checks a bound-cookie value: MAC, expiry, and that the
// session still exists. Returns the binding on success.
func (m *DBSCManager) ValidateCookie(value string) (*DBSCSessionBinding, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[parts[0]]
	if s == nil || time.Now().UTC().After(s.binding.ExpiresAt) {
		return nil, false
	}
	want := m.cookieValue(s)
	if !hmac.Equal([]byte(want), []byte(value)) {
		return nil, false
	}
	b := s.binding
	return &b, true
}

// Binding returns the session binding record, if present.
func (m *DBSCManager) Binding(sessionID string) (*DBSCSessionBinding, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil {
		return nil, false
	}
	b := s.binding
	return &b, true
}

// DBSCChallengeMessage is the exact byte string the device key signs
// (ES256 over SHA-256 of this) to refresh a session.
func DBSCChallengeMessage(sessionID, challenge string) []byte {
	return []byte("vayu-dbsc-refresh-v1:" + sessionID + ":" + challenge)
}

// Refresh verifies the device signature over the current challenge,
// rotates the challenge, and issues a fresh short-lived cookie.
// Signature may be ASN.1 DER or raw r||s (64 bytes).
func (m *DBSCManager) Refresh(sessionID string, signature []byte) (*DBSCRegistration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	now := time.Now().UTC()
	if s == nil {
		return nil, errors.New("vayu: DBSC unknown session")
	}
	if now.After(s.chalExp) {
		return nil, errors.New("vayu: DBSC challenge expired")
	}
	digest := sha256.Sum256(DBSCChallengeMessage(sessionID, s.challenge))
	ok := ecdsa.VerifyASN1(s.pub, digest[:], signature)
	if !ok && len(signature) == 64 {
		r := new(big.Int).SetBytes(signature[:32])
		sv := new(big.Int).SetBytes(signature[32:])
		ok = ecdsa.Verify(s.pub, digest[:], r, sv)
	}
	if !ok {
		m.emitLocked("dbsc.refresh.deny", s.binding.UserID, sessionID)
		return nil, errors.New("vayu: DBSC device signature invalid")
	}
	chalRaw, err := kavachRandom(32)
	if err != nil {
		return nil, err
	}
	s.challenge = kavachB64(chalRaw)
	s.chalExp = now.Add(m.cfg.ChallengeTTL)
	s.binding.ExpiresAt = now.Add(m.cfg.CookieTTL)
	s.binding.RefreshCount++
	m.emitLocked("dbsc.refresh", s.binding.UserID, sessionID)
	return &DBSCRegistration{
		SessionID: sessionID,
		Challenge: s.challenge,
		Cookie:    m.cookieValue(s),
		ExpiresAt: s.binding.ExpiresAt,
	}, nil
}

func (m *DBSCManager) emit(kind, user, session string) {
	if m.cfg.Sink != nil {
		_ = m.cfg.Sink.AppendSecurityEvent(SecurityEvent{Kind: kind, Actor: user, Subject: session})
	}
}
func (m *DBSCManager) emitLocked(kind, user, session string) { m.emit(kind, user, session) }

func (m *DBSCManager) setCookie(c Ctx, reg *DBSCRegistration) {
	c.SetCookieOpts(m.cfg.CookieName, reg.Cookie, CookieOptions{
		MaxAge:   int(m.cfg.CookieTTL.Seconds()),
		Path:     "/",
		Secure:   m.cfg.Secure,
		HTTPOnly: true,
		SameSite: "Strict",
	})
}

// RegisterHandler: POST {user_id, public_key_spki (base64url DER)} ->
// {session_id, challenge, expires_at} + bound cookie.
func (m *DBSCManager) RegisterHandler() Handler {
	return func(c Ctx) error {
		var req struct {
			UserID        string `json:"user_id"`
			PublicKeySPKI string `json:"public_key_spki"`
		}
		if json.Unmarshal(c.Body(), &req) != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": "bad request"})
		}
		spki, err := kavachUnB64(req.PublicKeySPKI)
		if err != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": "bad public_key_spki"})
		}
		pubAny, err := x509.ParsePKIXPublicKey(spki)
		pub, isEC := pubAny.(*ecdsa.PublicKey)
		if err != nil || !isEC {
			c.Status(400)
			return c.JSON(map[string]string{"error": "device key must be EC P-256 SPKI"})
		}
		reg, err := m.Register(req.UserID, pub)
		if err != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": err.Error()})
		}
		m.setCookie(c, reg)
		return c.JSON(reg)
	}
}

// RefreshHandler: POST {session_id, signature (base64url)} with the
// bound cookie present -> fresh cookie + next challenge.
func (m *DBSCManager) RefreshHandler() Handler {
	return func(c Ctx) error {
		var req struct {
			SessionID string `json:"session_id"`
			Signature string `json:"signature"`
		}
		if json.Unmarshal(c.Body(), &req) != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": "bad request"})
		}
		if _, ok := m.ValidateCookie(c.Cookie(m.cfg.CookieName)); !ok {
			c.Status(401)
			return c.JSON(map[string]string{"error": "bound cookie invalid or expired"})
		}
		sig, err := kavachUnB64(req.Signature)
		if err != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": "bad signature encoding"})
		}
		reg, err := m.Refresh(req.SessionID, sig)
		if err != nil {
			c.Status(401)
			return c.JSON(map[string]string{"error": err.Error()})
		}
		m.setCookie(c, reg)
		return c.JSON(reg)
	}
}

// MountDBSC mounts POST prefix+"/register" and prefix+"/refresh".
func (m *DBSCManager) MountDBSC(app *App, prefix string) {
	app.Post(prefix+"/register", m.RegisterHandler())
	app.Post(prefix+"/refresh", m.RefreshHandler())
}

// ================= Passkey attestation =================

// Minimal CBOR decoder (RFC 8949 subset): unsigned/negative ints,
// byte/text strings, arrays, maps, bool/null, definite and indefinite
// lengths. Floats are decoded as float64. Tags are skipped to their
// content. Depth and size are bounded; malformed input errors.
func kavachCBORDecode(data []byte) (any, error) {
	v, n, err := kavachCBORValue(data, 0)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, errors.New("vayu: trailing CBOR bytes")
	}
	return v, nil
}

func kavachCBORHead(data []byte) (major byte, arg uint64, indefinite bool, n int, err error) {
	if len(data) == 0 {
		return 0, 0, false, 0, io.ErrUnexpectedEOF
	}
	major, ai := data[0]>>5, data[0]&0x1f
	switch {
	case ai < 24:
		return major, uint64(ai), false, 1, nil
	case ai == 24:
		if len(data) < 2 {
			return 0, 0, false, 0, io.ErrUnexpectedEOF
		}
		return major, uint64(data[1]), false, 2, nil
	case ai == 25, ai == 26, ai == 27:
		size := 1 << (ai - 24) // 2,4,8
		if len(data) < 1+size {
			return 0, 0, false, 0, io.ErrUnexpectedEOF
		}
		var v uint64
		for i := 0; i < size; i++ {
			v = v<<8 | uint64(data[1+i])
		}
		return major, v, false, 1 + size, nil
	case ai == 31:
		return major, 0, true, 1, nil
	}
	return 0, 0, false, 0, fmt.Errorf("vayu: reserved CBOR additional info %d", ai)
}

func kavachCBORValue(data []byte, depth int) (any, int, error) {
	if depth > 16 {
		return nil, 0, errors.New("vayu: CBOR nesting too deep")
	}
	major, arg, indef, n, err := kavachCBORHead(data)
	if err != nil {
		return nil, 0, err
	}
	rest := data[n:]
	switch major {
	case 0:
		return arg, n, nil
	case 1:
		return -1 - int64(arg), n, nil
	case 2, 3: // byte / text string
		if indef {
			var buf []byte
			total := n
			for {
				if len(rest) > 0 && rest[0] == 0xff {
					total++
					break
				}
				chunk, used, err := kavachCBORValue(rest, depth+1)
				if err != nil {
					return nil, 0, err
				}
				switch c := chunk.(type) {
				case []byte:
					buf = append(buf, c...)
				case string:
					buf = append(buf, c...)
				default:
					return nil, 0, errors.New("vayu: bad indefinite CBOR string chunk")
				}
				rest, total = rest[used:], total+used
				if len(buf) > 1<<20 {
					return nil, 0, errors.New("vayu: CBOR string too large")
				}
			}
			if major == 3 {
				return string(buf), total, nil
			}
			return buf, total, nil
		}
		if arg > uint64(len(rest)) || arg > 1<<20 {
			return nil, 0, errors.New("vayu: CBOR string overruns input")
		}
		if major == 3 {
			return string(rest[:arg]), n + int(arg), nil
		}
		return append([]byte{}, rest[:arg]...), n + int(arg), nil
	case 4, 5:
		count := arg
		if indef {
			count = ^uint64(0)
		}
		if !indef && count > 100000 {
			return nil, 0, errors.New("vayu: CBOR container too large")
		}
		total := n
		if major == 4 {
			var arr []any
			for i := uint64(0); i < count; i++ {
				if indef && len(rest) > 0 && rest[0] == 0xff {
					total++
					break
				}
				v, used, err := kavachCBORValue(rest, depth+1)
				if err != nil {
					return nil, 0, err
				}
				arr = append(arr, v)
				rest, total = rest[used:], total+used
			}
			return arr, total, nil
		}
		m := map[any]any{}
		for i := uint64(0); i < count; i++ {
			if indef && len(rest) > 0 && rest[0] == 0xff {
				total++
				break
			}
			k, used, err := kavachCBORValue(rest, depth+1)
			if err != nil {
				return nil, 0, err
			}
			rest, total = rest[used:], total+used
			v, used, err := kavachCBORValue(rest, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[k] = v
			rest, total = rest[used:], total+used
		}
		return m, total, nil
	case 6: // tag: decode content
		v, used, err := kavachCBORValue(rest, depth+1)
		return v, n + used, err
	case 7:
		switch arg {
		case 20:
			return false, n, nil
		case 21:
			return true, n, nil
		case 22, 23:
			return nil, n, nil
		}
		if indef {
			return nil, 0, errors.New("vayu: unexpected CBOR break")
		}
		return arg, n, nil // simple/float payload bits; attestation does not use them
	}
	return nil, 0, errors.New("vayu: unreachable CBOR major type")
}

func cborMap(v any) (map[any]any, bool) {
	m, ok := v.(map[any]any)
	return m, ok
}
func cborInt(v any) (int64, bool) {
	switch n := v.(type) {
	case uint64:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}

// AttestationResult is a verified passkey registration.
type AttestationResult struct {
	Format         string // none | packed | fido-u2f
	CredentialID   []byte
	PublicKey      *ecdsa.PublicKey // ES256 credential key
	Counter        uint32
	AAGUID         []byte
	UserVerified   bool
	BackupEligible bool
	BackedUp       bool
	// Trust states exactly what was established:
	// "none" (no attestation), "self" (packed self-attestation),
	// "x5c-chain-verified" (chain to TrustedRoots), or
	// "x5c-unverified" (only when AllowUntrustedX5C is set).
	Trust string
}

// AttestationOptions controls VerifyPasskeyAttestation.
type AttestationOptions struct {
	ExpectedChallenge   string // base64url challenge from clientDataJSON; checked when set
	RequireUserVerified bool
	TrustedRoots        *x509.CertPool // for packed/fido-u2f x5c chains
	AllowUntrustedX5C   bool           // accept x5c signature without chain verification (labelled in result)
}

// parseAuthData parses authenticatorData including attested credential
// data and the COSE credential public key (EC2/ES256 only).
func parseAttestedAuthData(authData []byte) (credID []byte, pub *ecdsa.PublicKey, aaguid []byte, counter uint32, flags byte, err error) {
	if len(authData) < 37 {
		return nil, nil, nil, 0, 0, errors.New("vayu: authData too short")
	}
	flags = authData[32]
	counter = binary.BigEndian.Uint32(authData[33:37])
	if flags&0x40 == 0 { // AT flag
		return nil, nil, nil, 0, 0, errors.New("vayu: authData has no attested credential data")
	}
	rest := authData[37:]
	if len(rest) < 18 {
		return nil, nil, nil, 0, 0, errors.New("vayu: attested credential data truncated")
	}
	aaguid = append([]byte{}, rest[:16]...)
	credLen := int(binary.BigEndian.Uint16(rest[16:18]))
	rest = rest[18:]
	if credLen == 0 || credLen > 1023 || len(rest) < credLen {
		return nil, nil, nil, 0, 0, errors.New("vayu: bad credential id length")
	}
	credID = append([]byte{}, rest[:credLen]...)
	rest = rest[credLen:]
	// COSE key is one CBOR item; extensions may follow.
	coseAny, used, err := kavachCBORValue(rest, 0)
	if err != nil {
		return nil, nil, nil, 0, 0, fmt.Errorf("vayu: COSE key: %w", err)
	}
	_ = used
	cose, ok := cborMap(coseAny)
	if !ok {
		return nil, nil, nil, 0, 0, errors.New("vayu: COSE key is not a map")
	}
	// CBOR positive int keys decode as uint64, negative as int64.
	coseGet := func(key int64) any {
		if v, ok := cose[key]; ok {
			return v
		}
		if key >= 0 {
			return cose[uint64(key)]
		}
		return nil
	}
	kty, _ := cborInt(coseGet(1))
	alg, _ := cborInt(coseGet(3))
	crv, _ := cborInt(coseGet(-1))
	x, xok := coseGet(-2).([]byte)
	y, yok := coseGet(-3).([]byte)
	if kty != 2 || alg != -7 || crv != 1 || !xok || !yok || len(x) != 32 || len(y) != 32 {
		return nil, nil, nil, 0, 0, fmt.Errorf("vayu: unsupported COSE credential key kty=%d alg=%d crv=%d (only EC2/ES256/P-256)", kty, alg, crv)
	}
	pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, nil, nil, 0, 0, errors.New("vayu: credential public key not on P-256 curve")
	}
	return credID, pub, aaguid, counter, flags, nil
}

func verifyX5CChain(x5c []any, opts AttestationOptions) (leaf *x509.Certificate, trust string, err error) {
	if len(x5c) == 0 {
		return nil, "", errors.New("vayu: empty x5c")
	}
	certs := make([]*x509.Certificate, 0, len(x5c))
	for _, item := range x5c {
		der, ok := item.([]byte)
		if !ok {
			return nil, "", errors.New("vayu: x5c entry is not a byte string")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, "", fmt.Errorf("vayu: x5c certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	leaf = certs[0]
	if opts.TrustedRoots == nil {
		if opts.AllowUntrustedX5C {
			return leaf, "x5c-unverified", nil
		}
		return nil, "", errors.New("vayu: x5c attestation requires TrustedRoots (or explicit AllowUntrustedX5C)")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         opts.TrustedRoots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, "", fmt.Errorf("vayu: x5c chain verification: %w", err)
	}
	return leaf, "x5c-chain-verified", nil
}

func verifyES256(pub crypto.PublicKey, digest, sig []byte) bool {
	ec, ok := pub.(*ecdsa.PublicKey)
	return ok && ecdsa.VerifyASN1(ec, digest, sig)
}

// VerifyPasskeyAttestation verifies a WebAuthn registration attestation
// object. Supported formats: "none", "packed" (ES256; self-attestation
// or x5c), "fido-u2f" (x5c). All other formats are rejected.
func VerifyPasskeyAttestation(attestationObject, clientDataJSON []byte, expectedOrigin, rpID string, opts AttestationOptions) (*AttestationResult, error) {
	if expectedOrigin == "" || rpID == "" {
		return nil, errors.New("vayu: expected origin and RP ID are required")
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if json.Unmarshal(clientDataJSON, &clientData) != nil || clientData.Type != "webauthn.create" ||
		clientData.Origin != expectedOrigin || clientData.CrossOrigin {
		return nil, errors.New("vayu: clientData mismatch (type/origin/crossOrigin)")
	}
	if opts.ExpectedChallenge != "" && clientData.Challenge != opts.ExpectedChallenge {
		return nil, errors.New("vayu: clientData challenge mismatch")
	}
	decoded, err := kavachCBORDecode(attestationObject)
	if err != nil {
		return nil, fmt.Errorf("vayu: attestation object CBOR: %w", err)
	}
	obj, ok := cborMap(decoded)
	if !ok {
		return nil, errors.New("vayu: attestation object is not a CBOR map")
	}
	format, _ := obj["fmt"].(string)
	authData, _ := obj["authData"].([]byte)
	attStmt, _ := cborMap(obj["attStmt"])
	if format == "" || len(authData) == 0 {
		return nil, errors.New("vayu: attestation object missing fmt/authData")
	}
	rpHash := sha256.Sum256([]byte(rpID))
	if len(authData) < 37 || !bytes.Equal(authData[:32], rpHash[:]) {
		return nil, errors.New("vayu: authData RP ID hash mismatch")
	}
	credID, pub, aaguid, counter, flags, err := parseAttestedAuthData(authData)
	if err != nil {
		return nil, err
	}
	if flags&0x01 == 0 {
		return nil, errors.New("vayu: user-presence flag not set")
	}
	if opts.RequireUserVerified && flags&0x04 == 0 {
		return nil, errors.New("vayu: user-verification flag required but not set")
	}
	res := &AttestationResult{
		Format: format, CredentialID: credID, PublicKey: pub, Counter: counter,
		AAGUID: aaguid, UserVerified: flags&0x04 != 0,
		BackupEligible: flags&0x08 != 0, BackedUp: flags&0x10 != 0,
	}
	clientHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)

	switch format {
	case "none":
		if len(attStmt) != 0 {
			return nil, errors.New("vayu: none attestation must have empty attStmt")
		}
		res.Trust = "none"
	case "packed":
		alg, _ := cborInt(attStmt["alg"])
		sig, _ := attStmt["sig"].([]byte)
		if alg != -7 || len(sig) == 0 {
			return nil, fmt.Errorf("vayu: packed attestation alg=%d unsupported (only ES256/-7)", alg)
		}
		if x5cRaw, present := attStmt["x5c"]; present {
			x5c, _ := x5cRaw.([]any)
			leaf, trust, err := verifyX5CChain(x5c, opts)
			if err != nil {
				return nil, err
			}
			if !verifyES256(leaf.PublicKey, digest[:], sig) {
				return nil, errors.New("vayu: packed x5c signature invalid")
			}
			res.Trust = trust
		} else {
			if !ecdsa.VerifyASN1(pub, digest[:], sig) {
				return nil, errors.New("vayu: packed self-attestation signature invalid")
			}
			res.Trust = "self"
		}
	case "fido-u2f":
		sig, _ := attStmt["sig"].([]byte)
		x5c, _ := attStmt["x5c"].([]any)
		if len(sig) == 0 || len(x5c) == 0 {
			return nil, errors.New("vayu: fido-u2f attestation requires sig and x5c")
		}
		leaf, trust, err := verifyX5CChain(x5c, opts)
		if err != nil {
			return nil, err
		}
		// 0x00 || rpIdHash || clientDataHash || credentialId || 0x04||x||y
		point := elliptic.Marshal(elliptic.P256(), pub.X, pub.Y)
		msg := []byte{0x00}
		msg = append(msg, rpHash[:]...)
		msg = append(msg, clientHash[:]...)
		msg = append(msg, credID...)
		msg = append(msg, point...)
		d := sha256.Sum256(msg)
		if !verifyES256(leaf.PublicKey, d[:], sig) {
			return nil, errors.New("vayu: fido-u2f signature invalid")
		}
		res.Trust = trust
	default:
		return nil, fmt.Errorf("vayu: attestation format %q unsupported (supported: none, packed, fido-u2f)", format)
	}
	return res, nil
}

// RegisterAttestedPasskey verifies an attestation and registers the
// credential in store for userID.
func RegisterAttestedPasskey(store *PasskeyStore, userID string, attestationObject, clientDataJSON []byte, expectedOrigin, rpID string, opts AttestationOptions) (*AttestationResult, error) {
	res, err := VerifyPasskeyAttestation(attestationObject, clientDataJSON, expectedOrigin, rpID, opts)
	if err != nil {
		return nil, err
	}
	store.Register(&PasskeyCredential{
		ID:        kavachB64(res.CredentialID),
		UserID:    userID,
		PublicKey: res.PublicKey,
		Counter:   res.Counter,
	})
	return res, nil
}

// ================= Privacy Pass (RSA blind, RFC 9474 profile) =================

// PrivacyPassTokenType labels the exact token construction. This is
// the RFC 9474 RSABSSA-SHA384-PSS blind-signature profile with a
// Vayu JSON envelope — not an RFC 9578 wire token type.
const PrivacyPassTokenType = "vayu-rsabssa-sha384-pss-v1 (RFC9474 RSABSSA-SHA384-PSS math; not RFC9578 wire format)"

// PrivacyPassToken is a redeemable token. Input is
// random(32) || context-binding bytes chosen at preparation; the
// issuer never sees Input (only its blinded PSS encoding).
type PrivacyPassToken struct {
	Type      string `json:"type"`
	IssuerKey string `json:"issuer_key"` // key id (SHA-256 SPKI thumbprint)
	Input     string `json:"input"`      // base64url
	Signature string `json:"signature"`  // base64url unblinded RSA-PSS signature
}

func privacyPassKeyID(pub *rsa.PublicKey) string {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(spki)
	return hex.EncodeToString(h[:8])
}

// emsaPSSEncode is EMSA-PSS-ENCODE (RFC 8017) with SHA-384,
// MGF1-SHA384, salt length 48 — the RSABSSA-SHA384-PSS encoding.
func emsaPSSEncode(msg []byte, emBits int) ([]byte, error) {
	hLen, sLen := sha512.Size384, 48
	emLen := (emBits + 7) / 8
	if emLen < hLen+sLen+2 {
		return nil, errors.New("vayu: RSA key too small for RSABSSA-SHA384-PSS")
	}
	salt, err := kavachRandom(sLen)
	if err != nil {
		return nil, err
	}
	mHash := sha512.Sum384(msg)
	h := sha512.New384()
	h.Write(make([]byte, 8))
	h.Write(mHash[:])
	h.Write(salt)
	H := h.Sum(nil)
	db := make([]byte, emLen-hLen-1)
	db[len(db)-sLen-1] = 0x01
	copy(db[len(db)-sLen:], salt)
	mask := mgf1SHA384(H, len(db))
	for i := range db {
		db[i] ^= mask[i]
	}
	db[0] &= 0xff >> (8*emLen - emBits)
	return append(append(db, H...), 0xbc), nil
}

func mgf1SHA384(seed []byte, length int) []byte {
	var out []byte
	for counter := uint32(0); len(out) < length; counter++ {
		h := sha512.New384()
		h.Write(seed)
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], counter)
		h.Write(c[:])
		out = append(out, h.Sum(nil)...)
	}
	return out[:length]
}

// PrivacyPassClientState holds blinding state between blind and finalize.
type PrivacyPassClientState struct {
	pub   *rsa.PublicKey
	input []byte
	rInv  *big.Int
}

// BlindPrivacyPassToken prepares a token for context (e.g. origin /
// purpose string bound into the signed input) and returns the blinded
// request to send to the issuer. The issuer learns nothing about the
// input from the blinded value (fresh random blinding factor).
func BlindPrivacyPassToken(pub *rsa.PublicKey, context string) (*PrivacyPassClientState, []byte, error) {
	if pub == nil || pub.N.BitLen() < 2048 {
		return nil, nil, errors.New("vayu: Privacy Pass issuer key must be RSA >= 2048 bits")
	}
	prefix, err := kavachRandom(32) // RFC 9474 randomized preparation
	if err != nil {
		return nil, nil, err
	}
	input := append(append([]byte{}, prefix...), context...)
	em, err := emsaPSSEncode(input, pub.N.BitLen()-1)
	if err != nil {
		return nil, nil, err
	}
	m := new(big.Int).SetBytes(em)
	if m.Cmp(pub.N) >= 0 {
		return nil, nil, errors.New("vayu: PSS encoding out of range")
	}
	// Random blinding factor r coprime to n.
	for {
		rBytes, err := kavachRandom(len(pub.N.Bytes()))
		if err != nil {
			return nil, nil, err
		}
		r := new(big.Int).SetBytes(rBytes)
		r.Mod(r, pub.N)
		if r.Sign() <= 0 {
			continue
		}
		rInv := new(big.Int).ModInverse(r, pub.N)
		if rInv == nil {
			continue
		}
		blinded := new(big.Int).Mul(m, new(big.Int).Exp(r, big.NewInt(int64(pub.E)), pub.N))
		blinded.Mod(blinded, pub.N)
		out := make([]byte, len(pub.N.Bytes()))
		blinded.FillBytes(out)
		return &PrivacyPassClientState{pub: pub, input: input, rInv: rInv}, out, nil
	}
}

// Finalize unblinds the issuer's blind signature into a token and
// verifies it locally before returning.
func (s *PrivacyPassClientState) Finalize(blindSig []byte) (*PrivacyPassToken, error) {
	bs := new(big.Int).SetBytes(blindSig)
	if bs.Cmp(s.pub.N) >= 0 {
		return nil, errors.New("vayu: blind signature out of range")
	}
	sig := new(big.Int).Mul(bs, s.rInv)
	sig.Mod(sig, s.pub.N)
	sigBytes := make([]byte, len(s.pub.N.Bytes()))
	sig.FillBytes(sigBytes)
	tok := &PrivacyPassToken{
		Type:      PrivacyPassTokenType,
		IssuerKey: privacyPassKeyID(s.pub),
		Input:     kavachB64(s.input),
		Signature: kavachB64(sigBytes),
	}
	if err := verifyPrivacyPassToken(s.pub, tok, ""); err != nil {
		return nil, fmt.Errorf("vayu: finalized token does not verify: %w", err)
	}
	return tok, nil
}

func verifyPrivacyPassToken(pub *rsa.PublicKey, tok *PrivacyPassToken, wantContext string) error {
	if tok == nil || tok.Type != PrivacyPassTokenType || tok.IssuerKey != privacyPassKeyID(pub) {
		return errors.New("vayu: token type/issuer mismatch")
	}
	input, err := kavachUnB64(tok.Input)
	if err != nil || len(input) < 32 {
		return errors.New("vayu: bad token input")
	}
	if wantContext != "" && string(input[32:]) != wantContext {
		return errors.New("vayu: token context mismatch")
	}
	sig, err := kavachUnB64(tok.Signature)
	if err != nil {
		return errors.New("vayu: bad token signature encoding")
	}
	h := sha512.Sum384(input)
	return rsa.VerifyPSS(pub, crypto.SHA384, h[:], sig, &rsa.PSSOptions{
		SaltLength: 48,
		Hash:       crypto.SHA384,
	})
}

// PrivacyPassIssuer blind-signs token requests. It sees only blinded
// values, so issuance cannot be linked to redemption by the token
// contents (network-level unlinkability still needs OHTTP/relay
// separation — see OHTTP below).
type PrivacyPassIssuer struct {
	key  *rsa.PrivateKey
	sink SecurityEventSink
}

func NewPrivacyPassIssuer(key *rsa.PrivateKey, sink SecurityEventSink) (*PrivacyPassIssuer, error) {
	if key == nil || key.N.BitLen() < 2048 {
		return nil, errors.New("vayu: Privacy Pass issuer key must be RSA >= 2048 bits")
	}
	return &PrivacyPassIssuer{key: key, sink: sink}, nil
}

// PublicKey returns the issuer verification key (publish via ledger
// trust root TrustRootPrivacyPassIssuer).
func (i *PrivacyPassIssuer) PublicKey() *rsa.PublicKey { return &i.key.PublicKey }

// Issue blind-signs one blinded request.
func (i *PrivacyPassIssuer) Issue(blinded []byte) ([]byte, error) {
	m := new(big.Int).SetBytes(blinded)
	if m.Sign() <= 0 || m.Cmp(i.key.N) >= 0 {
		return nil, errors.New("vayu: blinded request out of range")
	}
	// Raw RSA private operation. NOTE: big.Int.Exp is not constant
	// time; deploy the issuer key behind an HSM/KMS or accept this
	// limitation for a rate-limit token issuer (labelled, not hidden).
	sig := new(big.Int).Exp(m, i.key.D, i.key.N)
	out := make([]byte, len(i.key.N.Bytes()))
	sig.FillBytes(out)
	if i.sink != nil {
		_ = i.sink.AppendSecurityEvent(SecurityEvent{Kind: "privacypass.issue", Subject: privacyPassKeyID(&i.key.PublicKey)})
	}
	return out, nil
}

// IssueHandler: POST {blinded: base64url} -> {blind_signature}.
func (i *PrivacyPassIssuer) IssueHandler() Handler {
	return func(c Ctx) error {
		var req struct {
			Blinded string `json:"blinded"`
		}
		if json.Unmarshal(c.Body(), &req) != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": "bad request"})
		}
		blinded, err := kavachUnB64(req.Blinded)
		if err != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": "bad blinded encoding"})
		}
		sig, err := i.Issue(blinded)
		if err != nil {
			c.Status(400)
			return c.JSON(map[string]string{"error": err.Error()})
		}
		return c.JSON(map[string]string{"blind_signature": kavachB64(sig)})
	}
}

// PrivacyPassOriginConfig configures double-spend protection.
type PrivacyPassOriginConfig struct {
	Context  string        // required token context ("" = any)
	MaxSpent int           // bounded replay set; default 100000. Full = fail closed.
	SpentTTL time.Duration // default 24h
	Sink     SecurityEventSink
}

// PrivacyPassOrigin redeems tokens exactly once.
type PrivacyPassOrigin struct {
	mu    sync.Mutex
	pub   *rsa.PublicKey
	cfg   PrivacyPassOriginConfig
	spent map[[32]byte]time.Time
}

func NewPrivacyPassOrigin(pub *rsa.PublicKey, cfg PrivacyPassOriginConfig) *PrivacyPassOrigin {
	if cfg.MaxSpent <= 0 {
		cfg.MaxSpent = 100000
	}
	if cfg.SpentTTL <= 0 {
		cfg.SpentTTL = 24 * time.Hour
	}
	return &PrivacyPassOrigin{pub: pub, cfg: cfg, spent: map[[32]byte]time.Time{}}
}

var ErrPrivacyPassDoubleSpend = errors.New("vayu: Privacy Pass token already redeemed")

// Redeem verifies and burns a token. A second redemption of the same
// token always fails while its record is retained; when the bounded
// set is full of unexpired records, new redemptions fail closed
// rather than evicting (eviction would re-enable double-spend).
func (o *PrivacyPassOrigin) Redeem(tok *PrivacyPassToken) error {
	if err := verifyPrivacyPassToken(o.pub, tok, o.cfg.Context); err != nil {
		return err
	}
	input, _ := kavachUnB64(tok.Input)
	id := sha256.Sum256(input)
	now := time.Now().UTC()
	o.mu.Lock()
	defer o.mu.Unlock()
	if exp, seen := o.spent[id]; seen && now.Before(exp) {
		if o.cfg.Sink != nil {
			_ = o.cfg.Sink.AppendSecurityEvent(SecurityEvent{Kind: "privacypass.doublespend", Subject: hex.EncodeToString(id[:8])})
		}
		return ErrPrivacyPassDoubleSpend
	}
	if len(o.spent) >= o.cfg.MaxSpent {
		for k, exp := range o.spent {
			if !now.Before(exp) {
				delete(o.spent, k)
			}
		}
		if len(o.spent) >= o.cfg.MaxSpent {
			return errors.New("vayu: Privacy Pass replay set full; failing closed")
		}
	}
	o.spent[id] = now.Add(o.cfg.SpentTTL)
	if o.cfg.Sink != nil {
		_ = o.cfg.Sink.AppendSecurityEvent(SecurityEvent{Kind: "privacypass.redeem", Subject: hex.EncodeToString(id[:8])})
	}
	return nil
}

// RequirePrivacyPass is middleware: header X-Privacy-Pass-Token carries
// base64url(JSON token). Redemption burns the token.
func (o *PrivacyPassOrigin) RequirePrivacyPass() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			raw, err := kavachUnB64(c.Get("X-Privacy-Pass-Token"))
			var tok PrivacyPassToken
			if err != nil || json.Unmarshal(raw, &tok) != nil {
				c.Status(401)
				return c.JSON(map[string]string{"error": "privacy pass token required"})
			}
			if err := o.Redeem(&tok); err != nil {
				c.Status(401)
				return c.JSON(map[string]string{"error": err.Error()})
			}
			return next(c)
		}
	}
}

// ================= OHTTP (HPKE, Vayu message encoding) =================

// OHTTP message encoding (Vayu-defined, NOT RFC 9292 Binary HTTP):
// length-prefixed (uvarint) fields.
//   request:  method, authority, path, header-count, (name,value)*, body
//   response: status(uint16 BE), header-count, (name,value)*, body
// HPKE suite: DHKEM(X25519,HKDF-SHA256)=0x0020, HKDF-SHA256=0x0001,
// AES-128-GCM=0x0001. Encapsulated request wire form follows RFC 9458:
// keyID(1) || kemID(2) || kdfID(2) || aeadID(2) || enc(32) || ciphertext,
// info = "message/bhttp request" || 0x00 || header(7).
// Response: nonce(16) || AES-128-GCM ciphertext under a key/nonce
// derived via HKDF-SHA256 from the HPKE exporter secret bound to
// enc||nonce (RFC 9458-style derivation, Vayu labels).

const (
	ohttpKEMID  = 0x0020
	ohttpKDFID  = 0x0001
	ohttpAEADID = 0x0001
)

// OHTTPRequest is the decapsulated inner request.
type OHTTPRequest struct {
	Method    string
	Authority string
	Path      string
	Headers   map[string]string
	Body      []byte
}

// OHTTPResponse is the inner response to encapsulate.
type OHTTPResponse struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

func ohttpWriteField(buf *bytes.Buffer, b []byte) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(b)))
	buf.Write(tmp[:n])
	buf.Write(b)
}

func ohttpReadField(r *bytes.Reader) ([]byte, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > 16<<20 {
		return nil, errors.New("vayu: OHTTP field too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func ohttpEncodeRequest(req *OHTTPRequest) []byte {
	var buf bytes.Buffer
	ohttpWriteField(&buf, []byte(req.Method))
	ohttpWriteField(&buf, []byte(req.Authority))
	ohttpWriteField(&buf, []byte(req.Path))
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(req.Headers)))
	buf.Write(tmp[:n])
	for k, v := range req.Headers {
		ohttpWriteField(&buf, []byte(k))
		ohttpWriteField(&buf, []byte(v))
	}
	ohttpWriteField(&buf, req.Body)
	return buf.Bytes()
}

func ohttpDecodeRequest(data []byte) (*OHTTPRequest, error) {
	r := bytes.NewReader(data)
	req := &OHTTPRequest{Headers: map[string]string{}}
	fields := make([][]byte, 3)
	for i := range fields {
		b, err := ohttpReadField(r)
		if err != nil {
			return nil, err
		}
		fields[i] = b
	}
	req.Method, req.Authority, req.Path = string(fields[0]), string(fields[1]), string(fields[2])
	count, err := binary.ReadUvarint(r)
	if err != nil || count > 256 {
		return nil, errors.New("vayu: bad OHTTP header count")
	}
	for i := uint64(0); i < count; i++ {
		k, err := ohttpReadField(r)
		if err != nil {
			return nil, err
		}
		v, err := ohttpReadField(r)
		if err != nil {
			return nil, err
		}
		req.Headers[string(k)] = string(v)
	}
	body, err := ohttpReadField(r)
	if err != nil {
		return nil, err
	}
	req.Body = body
	if r.Len() != 0 {
		return nil, errors.New("vayu: trailing OHTTP request bytes")
	}
	return req, nil
}

func ohttpEncodeResponse(resp *OHTTPResponse) []byte {
	var buf bytes.Buffer
	var st [2]byte
	binary.BigEndian.PutUint16(st[:], uint16(resp.Status))
	buf.Write(st[:])
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(resp.Headers)))
	buf.Write(tmp[:n])
	for k, v := range resp.Headers {
		ohttpWriteField(&buf, []byte(k))
		ohttpWriteField(&buf, []byte(v))
	}
	ohttpWriteField(&buf, resp.Body)
	return buf.Bytes()
}

func ohttpDecodeResponse(data []byte) (*OHTTPResponse, error) {
	if len(data) < 2 {
		return nil, errors.New("vayu: short OHTTP response")
	}
	resp := &OHTTPResponse{Status: int(binary.BigEndian.Uint16(data[:2])), Headers: map[string]string{}}
	r := bytes.NewReader(data[2:])
	count, err := binary.ReadUvarint(r)
	if err != nil || count > 256 {
		return nil, errors.New("vayu: bad OHTTP response header count")
	}
	for i := uint64(0); i < count; i++ {
		k, err := ohttpReadField(r)
		if err != nil {
			return nil, err
		}
		v, err := ohttpReadField(r)
		if err != nil {
			return nil, err
		}
		resp.Headers[string(k)] = string(v)
	}
	body, err := ohttpReadField(r)
	if err != nil {
		return nil, err
	}
	resp.Body = body
	return resp, nil
}

func ohttpHeader(keyID byte) []byte {
	hdr := make([]byte, 7)
	hdr[0] = keyID
	binary.BigEndian.PutUint16(hdr[1:3], ohttpKEMID)
	binary.BigEndian.PutUint16(hdr[3:5], ohttpKDFID)
	binary.BigEndian.PutUint16(hdr[5:7], ohttpAEADID)
	return hdr
}

func ohttpInfo(hdr []byte) []byte {
	return append(append([]byte("message/bhttp request"), 0), hdr...)
}

// hkdfSHA256 is HKDF-Extract+Expand (RFC 5869) with SHA-256.
func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(secret)
	prk := mac.Sum(nil)
	var out, t []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac = hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

func ohttpResponseAEAD(exporterSecret, enc, nonce []byte) (cipher.AEAD, []byte, error) {
	salt := append(append([]byte{}, enc...), nonce...)
	key := hkdfSHA256(exporterSecret, salt, []byte("vayu-ohttp-response-key"), 16)
	iv := hkdfSHA256(exporterSecret, salt, []byte("vayu-ohttp-response-nonce"), 12)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	return gcm, iv, err
}

// OHTTPGateway decapsulates requests with its X25519 key and
// encapsulates responses. The relay never holds this key.
type OHTTPGateway struct {
	KeyID   byte
	priv    *ecdh.PrivateKey
	Handler func(req *OHTTPRequest) (*OHTTPResponse, error)
	Sink    SecurityEventSink
}

// NewOHTTPGateway generates a fresh gateway key when priv is nil.
func NewOHTTPGateway(keyID byte, priv *ecdh.PrivateKey, handler func(*OHTTPRequest) (*OHTTPResponse, error)) (*OHTTPGateway, error) {
	if priv == nil {
		var err error
		priv, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
	}
	if handler == nil {
		return nil, errors.New("vayu: OHTTP gateway handler required")
	}
	return &OHTTPGateway{KeyID: keyID, priv: priv, Handler: handler}, nil
}

// PublicKeyBytes is the gateway encapsulation key clients need.
func (g *OHTTPGateway) PublicKeyBytes() []byte { return g.priv.PublicKey().Bytes() }

// KeyConfig is the publishable key configuration (ledger trust root
// TrustRootOHTTP): keyID || kemID || kdfID || aeadID || public key.
func (g *OHTTPGateway) KeyConfig() []byte {
	return append(ohttpHeader(g.KeyID), g.PublicKeyBytes()...)
}

// Handle decapsulates one encapsulated request and returns the
// encapsulated response.
func (g *OHTTPGateway) Handle(encapsulated []byte) ([]byte, error) {
	if len(encapsulated) < 7+32 {
		return nil, errors.New("vayu: encapsulated OHTTP request too short")
	}
	hdr := encapsulated[:7]
	if hdr[0] != g.KeyID ||
		binary.BigEndian.Uint16(hdr[1:3]) != ohttpKEMID ||
		binary.BigEndian.Uint16(hdr[3:5]) != ohttpKDFID ||
		binary.BigEndian.Uint16(hdr[5:7]) != ohttpAEADID {
		return nil, errors.New("vayu: unsupported OHTTP key config / suite")
	}
	enc, ct := encapsulated[7:39], encapsulated[39:]
	priv, err := hpke.NewDHKEMPrivateKey(g.priv)
	if err != nil {
		return nil, err
	}
	recipient, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES128GCM(), ohttpInfo(hdr))
	if err != nil {
		return nil, err
	}
	plain, err := recipient.Open(nil, ct)
	if err != nil {
		return nil, fmt.Errorf("vayu: OHTTP decapsulation failed: %w", err)
	}
	req, err := ohttpDecodeRequest(plain)
	if err != nil {
		return nil, err
	}
	resp, err := g.Handler(req)
	if err != nil {
		return nil, err
	}
	if resp.Status == 0 {
		resp.Status = 200
	}
	exporter, err := recipient.Export("message/bhttp response", 32)
	if err != nil {
		return nil, err
	}
	nonce, err := kavachRandom(16)
	if err != nil {
		return nil, err
	}
	aead, iv, err := ohttpResponseAEAD(exporter, enc, nonce)
	if err != nil {
		return nil, err
	}
	out := append(append([]byte{}, nonce...), aead.Seal(nil, iv, ohttpEncodeResponse(resp), nil)...)
	if g.Sink != nil {
		_ = g.Sink.AppendSecurityEvent(SecurityEvent{Kind: "ohttp.gateway", Subject: req.Authority})
	}
	return out, nil
}

// HTTPHandler mounts the gateway as a Vayu handler
// (Content-Type: message/ohttp-req -> message/ohttp-res).
func (g *OHTTPGateway) HTTPHandler() Handler {
	return func(c Ctx) error {
		out, err := g.Handle(c.Body())
		if err != nil {
			c.Status(400)
			return c.SendString("bad encapsulated request")
		}
		c.SetContentType("message/ohttp-res")
		return c.SendBytes(out)
	}
}

// OHTTPClient encapsulates requests to a gateway public key.
type OHTTPClient struct {
	KeyID     byte
	GatewayPK []byte // X25519 public key bytes
}

// OHTTPClientState decapsulates the matching response.
type OHTTPClientState struct {
	sender *hpke.Sender
	enc    []byte
}

func (cl *OHTTPClient) Encapsulate(req *OHTTPRequest) ([]byte, *OHTTPClientState, error) {
	pub, err := ecdh.X25519().NewPublicKey(cl.GatewayPK)
	if err != nil {
		return nil, nil, err
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	hdr := ohttpHeader(cl.KeyID)
	enc, sender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(), hpke.AES128GCM(), ohttpInfo(hdr))
	if err != nil {
		return nil, nil, err
	}
	ct, err := sender.Seal(nil, ohttpEncodeRequest(req))
	if err != nil {
		return nil, nil, err
	}
	out := append(append(append([]byte{}, hdr...), enc...), ct...)
	return out, &OHTTPClientState{sender: sender, enc: enc}, nil
}

func (s *OHTTPClientState) DecapsulateResponse(encapsulated []byte) (*OHTTPResponse, error) {
	if len(encapsulated) < 16 {
		return nil, errors.New("vayu: encapsulated OHTTP response too short")
	}
	nonce, ct := encapsulated[:16], encapsulated[16:]
	exporter, err := s.sender.Export("message/bhttp response", 32)
	if err != nil {
		return nil, err
	}
	aead, iv, err := ohttpResponseAEAD(exporter, s.enc, nonce)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, iv, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("vayu: OHTTP response decapsulation failed: %w", err)
	}
	return ohttpDecodeResponse(plain)
}

// OHTTPRelay forwards opaque encapsulated bytes to a gateway. It has
// no key material and cannot read inner requests or responses; it
// learns only client IP, timing and sizes (that separation is the
// point — run relay and gateway under different operators).
type OHTTPRelay struct {
	GatewayURL string
	Client     *http.Client // default http.DefaultClient
	// Forward, when set, replaces the HTTP forward (tests/custom transport).
	Forward  func(ctx context.Context, encapsulated []byte) ([]byte, error)
	MaxBytes int64 // default 1 MiB
}

func (r *OHTTPRelay) ForwardBytes(ctx context.Context, encapsulated []byte) ([]byte, error) {
	max := r.MaxBytes
	if max <= 0 {
		max = 1 << 20
	}
	if int64(len(encapsulated)) > max {
		return nil, errors.New("vayu: encapsulated OHTTP request too large")
	}
	if r.Forward != nil {
		return r.Forward(ctx, encapsulated)
	}
	client := r.Client
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.GatewayURL, bytes.NewReader(encapsulated))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "message/ohttp-req")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vayu: OHTTP gateway returned %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// HTTPHandler mounts the relay as a Vayu handler.
func (r *OHTTPRelay) HTTPHandler() Handler {
	return func(c Ctx) error {
		out, err := r.ForwardBytes(c.Context(), c.Body())
		if err != nil {
			c.Status(502)
			return c.SendString("relay forward failed")
		}
		c.SetContentType("message/ohttp-res")
		return c.SendBytes(out)
	}
}
