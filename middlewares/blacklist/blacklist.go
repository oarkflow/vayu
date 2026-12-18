package blacklist

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"time"
)

type TokenBlacklist struct {
	mu     sync.RWMutex
	tokens map[string]time.Time
}

func New() *TokenBlacklist { return &TokenBlacklist{tokens: map[string]time.Time{}} }

func hashKey(k string) string {
	h := sha256.Sum256([]byte(k))
	return fmt.Sprintf("%x", h)
}

func (b *TokenBlacklist) Revoke(token string, expiry time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens[hashKey(token)] = expiry
}

func (b *TokenBlacklist) IsRevoked(token string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	exp, ok := b.tokens[hashKey(token)]
	return ok && time.Now().Before(exp)
}
