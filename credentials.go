package vayu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/oarkflow/vayu/json"
)

// Credential store: named secrets encrypted at rest with AES-256-GCM
// (key derived from a passphrase with PBKDF2-HMAC-SHA256; use a strong
// passphrase from the environment). Workflows reference credentials by name only;
// secret values never appear in workflow JSON, logs, or traces.

type credentialStore struct {
	mu    sync.Mutex
	path  string
	key   [32]byte
	salt  []byte
	items map[string]string // name -> base64(nonce|ciphertext)
}

type credentialDisk struct {
	Version int               `json:"version"`
	Salt    string            `json:"salt"`
	Check   string            `json:"check"`
	Items   map[string]string `json:"items"`
}

const credentialKDFIterations = 600000

func credentialKey(passphrase string, salt []byte) [32]byte {
	derived := pbkdf2([]byte(passphrase), salt, credentialKDFIterations, 32)
	var key [32]byte
	copy(key[:], derived)
	return key
}

func credentialKeyCheck(key [32]byte) []byte {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte("vayu credential store key check v2"))
	return m.Sum(nil)
}

func encryptCredential(key [32]byte, value string) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(value), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func decryptCredential(key [32]byte, enc string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return "", fmt.Errorf("credential ciphertext is truncated")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("credential decrypt failed (wrong passphrase?)")
	}
	return string(plain), nil
}

// OpenCredentialStore opens/creates an encrypted credential store.
func (a *App) OpenCredentialStore(path, passphrase string) error {
	if passphrase == "" {
		return fmt.Errorf("vayu: credential passphrase required")
	}
	cs := &credentialStore{path: path, items: map[string]string{}}
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		var disk credentialDisk
		if err := json.Unmarshal(data, &disk); err == nil && disk.Version == 2 && disk.Items != nil {
			salt, err := base64.RawStdEncoding.DecodeString(disk.Salt)
			if err != nil || len(salt) < 16 {
				return fmt.Errorf("vayu: credential store has invalid KDF salt")
			}
			cs.salt = salt
			cs.key = credentialKey(passphrase, salt)
			check, err := base64.RawStdEncoding.DecodeString(disk.Check)
			if err != nil || !hmac.Equal(check, credentialKeyCheck(cs.key)) {
				return fmt.Errorf("vayu: credential store passphrase is incorrect")
			}
			cs.items = disk.Items
		} else {
			// Migrate legacy stores (top-level name -> ciphertext maps) on
			// successful open. Legacy values were encrypted with SHA-256 of
			// the passphrase, so authenticate every value before rewriting.
			var legacy map[string]string
			if err := json.Unmarshal(data, &legacy); err != nil || legacy == nil {
				return fmt.Errorf("vayu: credential store corrupt")
			}
			legacyKey := sha256.Sum256([]byte(passphrase))
			values := make(map[string]string, len(legacy))
			for name, enc := range legacy {
				value, err := decryptCredential(legacyKey, enc)
				if err != nil {
					return fmt.Errorf("vayu: legacy credential store could not be opened: %w", err)
				}
				values[name] = value
			}
			cs.salt = make([]byte, 16)
			if _, err := io.ReadFull(rand.Reader, cs.salt); err != nil {
				return err
			}
			cs.key = credentialKey(passphrase, cs.salt)
			for name, value := range values {
				enc, err := encryptCredential(cs.key, value)
				if err != nil {
					return err
				}
				cs.items[name] = enc
			}
			if err := cs.save(); err != nil {
				return err
			}
		}
	} else if err != nil && !os.IsNotExist(err) {
		return err
	} else {
		cs.salt = make([]byte, 16)
		if _, err := io.ReadFull(rand.Reader, cs.salt); err != nil {
			return err
		}
		cs.key = credentialKey(passphrase, cs.salt)
	}
	a.creds = cs
	return nil
}

func (cs *credentialStore) save() error {
	disk := credentialDisk{Version: 2, Salt: base64.RawStdEncoding.EncodeToString(cs.salt),
		Check: base64.RawStdEncoding.EncodeToString(credentialKeyCheck(cs.key)), Items: cs.items}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(cs.path)
	tmp, err := os.CreateTemp(dir, ".vayu-credentials-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, cs.path)
}

// SetCredential stores a secret by name.
func (a *App) SetCredential(name, value string) error {
	if a.creds == nil {
		return fmt.Errorf("vayu: credential store not open")
	}
	enc, err := encryptCredential(a.creds.key, value)
	if err != nil {
		return err
	}
	a.creds.mu.Lock()
	defer a.creds.mu.Unlock()
	a.creds.items[name] = enc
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
	plain, err := decryptCredential(a.creds.key, enc)
	if err != nil {
		return "", fmt.Errorf("vayu: credential %q: %w", name, err)
	}
	return plain, nil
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
