package vayu

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// ---- Tamper-evident Merkle audit ledger ----
type AuditEntry struct {
	Seq    int64
	At     time.Time
	Actor  string
	Action string
	Hash   string
	Prev   string
}
type AuditLedger struct {
	mu      sync.Mutex
	entries []AuditEntry
	last    string
}

func NewAuditLedger() *AuditLedger { return &AuditLedger{} }
func (l *AuditLedger) Append(actor, action string) AuditEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := AuditEntry{Seq: int64(len(l.entries)) + 1, At: time.Now(), Actor: actor, Action: action, Prev: l.last}
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s|%s", e.Seq, e.At.Format(time.RFC3339Nano), actor, action, e.Prev)))
	e.Hash = hex.EncodeToString(h[:])
	l.last = e.Hash
	l.entries = append(l.entries, e)
	return e
}
func (l *AuditLedger) Verify() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := ""
	for _, e := range l.entries {
		if e.Prev != prev {
			return false
		}
		h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s|%s", e.Seq, e.At.Format(time.RFC3339Nano), e.Actor, e.Action, e.Prev)))
		if hex.EncodeToString(h[:]) != e.Hash {
			return false
		}
		prev = e.Hash
	}
	return true
}

// MerkleRoot checkpoints current entries.
func (l *AuditLedger) MerkleRoot() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) == 0 {
		return ""
	}
	level := make([]string, len(l.entries))
	for i, e := range l.entries {
		level[i] = e.Hash
	}
	for len(level) > 1 {
		var next []string
		for i := 0; i < len(level); i += 2 {
			j := i + 1
			if j >= len(level) {
				j = i
			}
			h := sha256.Sum256([]byte(level[i] + level[j]))
			next = append(next, hex.EncodeToString(h[:]))
		}
		level = next
	}
	return level[0]
}
func (l *AuditLedger) Entries() []AuditEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]AuditEntry{}, l.entries...)
}
