package vayu

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"sync"
)

// ---- Passkeys/WebAuthn credential registry + assertion verify ----
// Challenge issuance + ECDSA assertion verification (ES256).
// Full attestation parsing (CBOR) is a plugin point.
type PasskeyStore struct {
	mu    sync.Mutex
	creds map[string]*PasskeyCredential // credentialID -> cred
}
type PasskeyCredential struct {
	ID        string
	UserID    string
	PublicKey *ecdsa.PublicKey
	Counter   uint32
}

func NewPasskeyStore() *PasskeyStore {
	return &PasskeyStore{creds: map[string]*PasskeyCredential{}}
}
func (s *PasskeyStore) Register(c *PasskeyCredential) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creds[c.ID] = c
}
func (s *PasskeyStore) Challenge() string {
	return base64.RawURLEncoding.EncodeToString([]byte(RandomToken()))
}

// VerifyAssertion checks ES256 signature over authData+hash(clientData).
func (s *PasskeyStore) VerifyAssertion(credID string, authData, clientDataHash, sig []byte) bool {
	s.mu.Lock()
	cred := s.creds[credID]
	s.mu.Unlock()
	if cred == nil || cred.PublicKey == nil {
		return false
	}
	h := sha256.Sum256(append(append([]byte{}, authData...), clientDataHash...))
	// ASN.1 DER signature
	var parsed struct{ R, S *big.Int }
	// minimal DER parse via ecdsa.VerifyASN1
	return ecdsa.VerifyASN1(cred.PublicKey, h[:], sig) && parsed.R == nil
}
