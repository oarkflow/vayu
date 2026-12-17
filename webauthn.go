package vayu

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"sync"
	"time"
)

// ---- Passkeys/WebAuthn credential registry + assertion verify ----
// Challenge issuance + ECDSA assertion verification (ES256).
// Full attestation parsing (CBOR) is a plugin point.
type PasskeyStore struct {
	mu         sync.Mutex
	creds      map[string]*PasskeyCredential // credentialID -> cred
	challenges map[string]passkeyChallenge
}

type passkeyChallenge struct {
	userID  string
	expires time.Time
}

type PasskeyAssertionOptions struct {
	RequireUserVerification bool
}

type PasskeyCredential struct {
	ID        string
	UserID    string
	PublicKey *ecdsa.PublicKey
	Counter   uint32
}

func NewPasskeyStore() *PasskeyStore {
	return &PasskeyStore{creds: map[string]*PasskeyCredential{}, challenges: map[string]passkeyChallenge{}}
}
func (s *PasskeyStore) Register(c *PasskeyCredential) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creds[c.ID] = c
}
func (s *PasskeyStore) Challenge() string {
	return s.ChallengeFor("")
}

// ChallengeFor issues a one-time challenge optionally bound to a user.
func (s *PasskeyStore) ChallengeFor(userID string) string {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return ""
	}
	challenge := base64.RawURLEncoding.EncodeToString(random)
	s.mu.Lock()
	now := time.Now()
	for value, issued := range s.challenges {
		if now.After(issued.expires) {
			delete(s.challenges, value)
		}
	}
	if len(s.challenges) >= 10000 {
		s.mu.Unlock()
		return ""
	}
	s.challenges[challenge] = passkeyChallenge{userID: userID, expires: now.Add(5 * time.Minute)}
	s.mu.Unlock()
	return challenge
}

// VerifyAssertion is a low-level signature check. It does not validate a
// WebAuthn ceremony. Use VerifyWebAuthnAssertion for login verification.
//
// Deprecated: call VerifyWebAuthnAssertion instead.
func (s *PasskeyStore) VerifyAssertion(credID string, authData, clientDataHash, sig []byte) bool {
	if len(clientDataHash) != sha256.Size {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cred := s.creds[credID]
	return verifyPasskeySignature(cred, authData, clientDataHash, sig)
}

// VerifyWebAuthnAssertion performs the complete RP-side checks available
// from an assertion: one-time challenge, type, origin, RP ID hash, user
// presence, signature, and authenticator counter.
func (s *PasskeyStore) VerifyWebAuthnAssertion(credID string, authData, clientDataJSON, sig []byte,
	expectedOrigin, rpID string) bool {
	return s.VerifyWebAuthnAssertionWithOptions(credID, authData, clientDataJSON, sig,
		expectedOrigin, rpID, PasskeyAssertionOptions{})
}

// VerifyWebAuthnAssertionWithOptions performs ceremony checks and can require
// the authenticator's user-verification flag when the RP policy requires it.
func (s *PasskeyStore) VerifyWebAuthnAssertionWithOptions(credID string, authData, clientDataJSON, sig []byte,
	expectedOrigin, rpID string, opts PasskeyAssertionOptions) bool {
	if expectedOrigin == "" || rpID == "" {
		return false
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if json.Unmarshal(clientDataJSON, &clientData) != nil || clientData.Type != "webauthn.get" ||
		clientData.Origin != expectedOrigin || clientData.CrossOrigin || len(authData) < 37 {
		return false
	}
	flags := authData[32]
	if flags&0x01 == 0 || flags&(0x02|0x20|0x40|0x80) != 0 ||
		(opts.RequireUserVerification && flags&0x04 == 0) {
		return false
	}
	rpHash := sha256.Sum256([]byte(rpID))
	if !equalBytes(authData[:32], rpHash[:]) {
		return false
	}
	clientHash := sha256.Sum256(clientDataJSON)
	s.mu.Lock()
	defer s.mu.Unlock()
	issued, ok := s.challenges[clientData.Challenge]
	if !ok || time.Now().After(issued.expires) {
		return false
	}
	cred := s.creds[credID]
	if cred == nil || (issued.userID != "" && issued.userID != cred.UserID) ||
		!verifyPasskeySignature(cred, authData, clientHash[:], sig) {
		return false
	}
	delete(s.challenges, clientData.Challenge)
	return true
}

func verifyPasskeySignature(cred *PasskeyCredential, authData, clientDataHash, sig []byte) bool {
	if len(authData) < 37 || authData[32]&0x01 == 0 {
		return false
	}
	counter := binary.BigEndian.Uint32(authData[33:37])
	if cred == nil || cred.PublicKey == nil {
		return false
	}
	// Authenticators with counters must advance monotonically. A zero
	// counter is permitted only when the credential has never reported one.
	if (cred.Counter != 0 || counter != 0) && counter <= cred.Counter {
		return false
	}
	h := sha256.Sum256(append(append([]byte{}, authData...), clientDataHash...))
	if !ecdsa.VerifyASN1(cred.PublicKey, h[:], sig) {
		return false
	}
	if counter > cred.Counter {
		cred.Counter = counter
	}
	return true
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
