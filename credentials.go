package vayu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"github.com/sujit/vayu/json"
	"io"
	"os"
	"sort"
	"sync"
)

// Credential store: named secrets encrypted at rest with AES-256-GCM
// (key derived from a passphrase via SHA-256; use a strong passphrase
// from the environment). Workflows reference credentials by name only;
// secret values never appear in workflow JSON, logs, or traces.

type credentialStore struct {
	mu    sync.Mutex
	path  string
	key   [32]byte
	items map[string]string // name -> base64(nonce|ciphertext)
}

// OpenCredentialStore opens/creates an encrypted credential store.
func (a *App) OpenCredentialStore(path, passphrase string) error {
	if passphrase == "" {
		return fmt.Errorf("vayu: credential passphrase required")
	}
	cs := &credentialStore{path: path, key: sha256.Sum256([]byte(passphrase)),
		items: map[string]string{}}
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &cs.items); err != nil {
			return fmt.Errorf("vayu: credential store corrupt: %w", err)
		}
	}
	a.creds = cs
	return nil
}

func (cs *credentialStore) save() error {
	data, err := json.MarshalIndent(cs.items, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cs.path, data, 0o600)
}

// SetCredential stores a secret by name.
func (a *App) SetCredential(name, value string) error {
	if a.creds == nil {
		return fmt.Errorf("vayu: credential store not open")
	}
	block, err := aes.NewCipher(a.creds.key[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nonce, nonce, []byte(value), nil)
	a.creds.mu.Lock()
	defer a.creds.mu.Unlock()
	a.creds.items[name] = base64.StdEncoding.EncodeToString(ct)
	return a.creds.save()
}

// GetCredential returns a secret by name.
func (a *App) GetCredential(name string) (string, error) {
	if a.creds == nil {
		return "", fmt.Errorf("vayu: credential store not open")
	}
	a.creds.mu.Lock()
	enc, ok := a.creds.items[name]
	a.creds.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("vayu: credential %q not found", name)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(a.creds.key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("vayu: credential %q corrupt", name)
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("vayu: credential %q decrypt failed (wrong passphrase?)", name)
	}
	return string(plain), nil
}

// CredentialNames lists credential names (never values).
func (a *App) CredentialNames() []string {
	if a.creds == nil {
		return nil
	}
	a.creds.mu.Lock()
	defer a.creds.mu.Unlock()
	var out []string
	for n := range a.creds.items {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// DeleteCredential removes a secret.
func (a *App) DeleteCredential(name string) error {
	if a.creds == nil {
		return fmt.Errorf("vayu: credential store not open")
	}
	a.creds.mu.Lock()
	defer a.creds.mu.Unlock()
	delete(a.creds.items, name)
	return a.creds.save()
}
