package vayu

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"encoding/json"
)

// Durable execution journal: append-only log of workflow execution
// lifecycle events. Survives process restarts; incomplete executions
// (started, never finished) are detectable for replay/alerting.
//
// Kavach (v7.3.0): file 0600 in a 0700 directory; every record is
// hash-chained to its predecessor (tamper-evident); secret-keyed
// vars/outputs are redacted by default. With JournalOptions.Key
// each record is AES-256-GCM encrypted (vars preserved for resume
// without plaintext secrets at rest) and plaintext/legacy records
// are refused on read. Single writer per directory.

type journal struct {
	mu       sync.Mutex
	file     *os.File
	path     string
	key      []byte
	expose   bool // explicit opt-in: store secrets unredacted (no key)
	lastHash string
}

type journalEvent struct {
	Type      string         `json:"type"` // started|step|finished
	ID        int64          `json:"id"`
	Workflow  string         `json:"workflow"`
	Status    string         `json:"status,omitempty"`
	Error     string         `json:"error,omitempty"`
	Vars      map[string]any `json:"vars,omitempty"`
	Outputs   map[string]any `json:"outputs,omitempty"`
	Timestamp time.Time      `json:"ts"`
}

// journalRecord is the on-disk envelope (v2). Hash chains over
// prev + payload (ciphertext when encrypted, event JSON otherwise).
type journalRecord struct {
	V     int           `json:"v"`
	Prev  string        `json:"prev,omitempty"`
	Hash  string        `json:"hash"`
	Enc   string        `json:"enc,omitempty"`   // base64(nonce||AES-GCM(event JSON))
	Event *journalEvent `json:"event,omitempty"` // plaintext (redacted) form
}

// JournalOptions configures EnableJournalWithOptions.
type JournalOptions struct {
	// Key is a 16/24/32-byte AES key (32 recommended). When set,
	// records are encrypted and secret vars survive for resume.
	Key []byte
	// ExposeSecrets stores vars/outputs unredacted without
	// encryption. Explicit opt-in only; default redacts secrets.
	ExposeSecrets bool
}

// EnableJournal opens (creating if needed) the execution journal in
// dir with redaction + integrity chain, no encryption.
func (a *App) EnableJournal(dir string) error {
	return a.EnableJournalWithOptions(dir, JournalOptions{})
}

func (a *App) EnableJournalWithOptions(dir string, opts JournalOptions) error {
	if len(opts.Key) != 0 && len(opts.Key) != 16 && len(opts.Key) != 24 && len(opts.Key) != 32 {
		return fmt.Errorf("vayu: journal key must be 16, 24 or 32 bytes")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "executions.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600) // tighten pre-existing files
	j := &journal{file: f, path: path, key: opts.Key, expose: opts.ExposeSecrets}
	// Resume the integrity chain from the last record. An existing
	// journal we cannot verify/decrypt (wrong key, tampered) is a
	// hard error — never append plaintext onto an encrypted chain.
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		_, hashes, err := j.readAll()
		if err != nil {
			f.Close()
			return err
		}
		if len(hashes) > 0 {
			j.lastHash = hashes[len(hashes)-1]
		}
	}
	a.journal = j
	return nil
}

func journalHash(prev string, payload []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{0})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

func (j *journal) encrypt(plain []byte) (string, error) {
	block, err := aes.NewCipher(j.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, nil)), nil
}

func (j *journal) decrypt(enc string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(j.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("vayu: journal record truncated")
	}
	return gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
}

func (a *App) journalWrite(ev journalEvent) {
	if a.journal == nil {
		return
	}
	j := a.journal
	ev.Timestamp = time.Now()
	if len(j.key) == 0 && !j.expose {
		// Redact secrets at rest; encrypted journals keep vars for
		// resume but never in plaintext.
		if ev.Vars != nil {
			ev.Vars = deepRedact(ev.Vars).(map[string]any)
		}
		if ev.Outputs != nil {
			ev.Outputs = deepRedact(ev.Outputs).(map[string]any)
		}
		if ev.Error != "" {
			ev.Error = RedactSecrets(ev.Error)
		}
	}
	plain, err := json.Marshal(ev)
	if err != nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	rec := journalRecord{V: 2, Prev: j.lastHash}
	var payload []byte
	if len(j.key) > 0 {
		enc, err := j.encrypt(plain)
		if err != nil {
			return
		}
		rec.Enc = enc
		payload = []byte(enc)
	} else {
		evCopy := ev
		rec.Event = &evCopy
		payload = plain
	}
	rec.Hash = journalHash(rec.Prev, payload)
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	if _, err := j.file.Write(append(b, '\n')); err != nil {
		return
	}
	_ = j.file.Sync()
	j.lastHash = rec.Hash
}

// readAll parses and verifies the journal. Legacy plaintext lines
// (pre-v2, no envelope) are accepted only when no key is set, and
// break the chain anchor (next record starts a fresh chain segment
// whose prev is the legacy line hash).
func (j *journal) readAll() ([]journalEvent, []string, error) {
	f, err := os.Open(j.path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var out []journalEvent
	var hashes []string
	prev := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec journalRecord
		if json.Unmarshal(line, &rec) != nil || rec.V != 2 {
			if len(j.key) > 0 {
				return nil, nil, fmt.Errorf("vayu: journal contains plaintext record but encryption key is set")
			}
			var ev journalEvent
			if json.Unmarshal(line, &ev) == nil && ev.Type != "" {
				out = append(out, ev)
				prev = journalHash("", line)
				hashes = append(hashes, prev)
			}
			continue
		}
		if rec.Prev != prev && prev != "" {
			return nil, nil, fmt.Errorf("vayu: journal integrity chain broken")
		}
		var payload []byte
		var ev journalEvent
		if rec.Enc != "" {
			if len(j.key) == 0 {
				return nil, nil, fmt.Errorf("vayu: journal is encrypted; open with JournalOptions.Key")
			}
			plain, err := j.decrypt(rec.Enc)
			if err != nil {
				return nil, nil, fmt.Errorf("vayu: journal decrypt: %w", err)
			}
			if err := json.Unmarshal(plain, &ev); err != nil {
				return nil, nil, err
			}
			payload = []byte(rec.Enc)
		} else if rec.Event != nil {
			if len(j.key) > 0 {
				return nil, nil, fmt.Errorf("vayu: journal contains plaintext record but encryption key is set")
			}
			ev = *rec.Event
			payload, _ = json.Marshal(ev)
		} else {
			return nil, nil, fmt.Errorf("vayu: journal record empty")
		}
		if journalHash(rec.Prev, payload) != rec.Hash {
			return nil, nil, fmt.Errorf("vayu: journal integrity check failed")
		}
		prev = rec.Hash
		hashes = append(hashes, rec.Hash)
		out = append(out, ev)
	}
	return out, hashes, sc.Err()
}

// JournalEvents reads all journal events (oldest first), verifying
// the integrity chain and decrypting when a key is configured.
func (a *App) JournalEvents() ([]journalEvent, error) {
	if a.journal == nil {
		return nil, nil
	}
	events, _, err := a.journal.readAll()
	return events, err
}

// IncompleteExecutions returns executions that started but never
// finished (crash/interruption candidates for replay).
func (a *App) IncompleteExecutions() ([]journalEvent, error) {
	events, err := a.JournalEvents()
	if err != nil {
		return nil, err
	}
	finished := map[int64]bool{}
	for _, ev := range events {
		if ev.Type == "finished" {
			finished[ev.ID] = true
		}
	}
	var out []journalEvent
	for _, ev := range events {
		if ev.Type == "started" && !finished[ev.ID] {
			out = append(out, ev)
		}
	}
	return out, nil
}

// ResumeWorkflow re-executes a JSON workflow, skipping nodes the journal
// shows already completed in the given execution (durable resume after
// a crash). Completed side-effecting nodes are not re-run; execution
// continues from their successors. Vars/outputs snapshots recorded at
// each completed step are restored before resuming, so downstream
// nodes see the crashed run's state. With a redacted (unencrypted)
// journal, secret vars restore as "***" — use an encrypted journal
// when resume needs secrets.
func (a *App) ResumeWorkflow(c *ctx, def *WorkflowDef, executionID int64) error {
	events, err := a.JournalEvents()
	if err != nil {
		return err
	}
	skip := map[string]bool{}
	for _, ev := range events {
		if ev.Type == "step" && ev.ID == executionID && ev.Status == "succeeded" {
			skip[ev.Error] = true // node name stored in Error field for step events
			if ev.Vars != nil {
				if c.vars == nil {
					c.vars = map[string]any{}
				}
				for k, v := range ev.Vars {
					c.vars[k] = v
				}
			}
			if ev.Outputs != nil {
				if c.outputs == nil {
					c.outputs = map[string]any{}
				}
				for k, v := range ev.Outputs {
					c.outputs[k] = v
				}
			}
		}
	}
	if c.locals == nil {
		c.locals = map[string]any{}
	}
	c.locals["resume_skip"] = skip
	return a.executeWorkflowDef(c, def)
}
