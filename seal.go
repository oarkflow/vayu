package vayu

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Kavach P3 — Seal: envelope encryption, blind indexes, crypto-shredding.
//
// Lean-path invariant: nothing in this file runs unless an application
// explicitly constructs a Sealer / LocalKeyring and calls it. No route,
// middleware, or pooled hot-path buffer is touched.
//
// Algorithm note (zero-dependency constraint): AES-256-GCM from the stdlib
// is the sealing algorithm. ChaCha20-Poly1305 exists in-tree as pure Go
// (chacha.go: chachaPolySeal/chachaPolyOpen) but that file is
// //go:build !vayu_lite, so referencing it here would break the lite
// build. The ciphertext format therefore carries an algorithm byte with
// SealAlgChaCha20Poly1305 reserved; enabling it needs a build-tagged
// seal_chacha.go (!vayu_lite) plus a lite stub returning
// ErrSealAlgUnsupported. golang.org/x/crypto is NOT vendored in this tree
// and must not be imported (zero deps).

// SealAlg identifies the AEAD used for a sealed field.
type SealAlg byte

const (
	SealAlgAES256GCM        SealAlg = 1
	SealAlgChaCha20Poly1305 SealAlg = 2 // reserved; see algorithm note above
)

var (
	ErrSealFormat          = errors.New("vayu: sealed value has invalid format")
	ErrSealAuth            = errors.New("vayu: sealed value authentication failed")
	ErrSealAlgUnsupported  = errors.New("vayu: seal algorithm not supported in this build")
	ErrKeyDestroyed        = errors.New("vayu: key has been destroyed (crypto-shredded)")
	ErrKeyNotFound         = errors.New("vayu: key not found")
	ErrKeyTombstoned       = errors.New("vayu: key id is tombstoned after shredding; explicit re-creation required")
	ErrBlindIndexNoSupport = errors.New("vayu: keyring does not support blind indexes")
	ErrShredApproval       = errors.New("vayu: crypto-shredding requires threshold approval")
	ErrShredCoolingOff     = errors.New("vayu: crypto-shredding cooling-off period has not elapsed")
	ErrSealSinkRequired    = errors.New("vayu: security event sink required but not configured")
)

// TenantKEKID is the keyring id of a tenant's key-encryption key.
func TenantKEKID(tenant string) string { return "tenant:" + tenant }

// SubjectKEKID is the keyring id of a per-subject KEK. Destroying this
// key crypto-shreds every field sealed for that subject, including copies
// in backups/replicas, because the wrapped DEKs become unrecoverable.
func SubjectKEKID(tenant, subject string) string {
	return "tenant:" + tenant + ":subject:" + subject
}

func sealKEKID(tenant, subject string) string {
	if subject == "" {
		return TenantKEKID(tenant)
	}
	return SubjectKEKID(tenant, subject)
}

// Optional keyring capabilities. A KMS/HSM Keyring implements only the
// contract interface; these extensions are used when present so key
// material (including blind-index MAC keys) never has to leave the
// keyring boundary.
type (
	// KeyVersioner reports the current KEK version for a key id.
	KeyVersioner interface {
		KeyVersion(ctx context.Context, kekID string) (uint32, error)
	}
	// KeyRotator creates a new KEK version; old versions remain usable
	// for unwrap until retired.
	KeyRotator interface {
		RotateKey(ctx context.Context, kekID string) (uint32, error)
	}
	// BlindIndexer computes a per-tenant blind index inside the keyring.
	// Leakage: a blind index is deterministic — equal plaintexts under the
	// same tenant+field produce equal indexes, so an attacker with the
	// stored indexes learns equality/frequency and can confirm guesses
	// only with the MAC key. Truncation (truncBytes) bounds that leakage
	// at the cost of false-positive collisions callers must filter by
	// opening candidates. It is equality lookup only; no range/order
	// leakage is provided or claimed.
	BlindIndexer interface {
		BlindIndex(ctx context.Context, kekID, field string, value []byte, truncBytes int) ([]byte, error)
	}
)

// ---------------------------------------------------------------------------
// LocalKeyring — DEVELOPMENT ONLY.
//
// Root key material lives in this process (and, in file mode, in a 0600
// file on local disk). That is exactly what Kavach's Seal design exists to
// avoid in production: use a KMS/HSM/threshold-broker Keyring there so the
// root never enters the app process. Construction therefore logs a loud
// warning and invokes the optional SecurityReport hook so the choice is
// visible in startup reports, not silent.
// ---------------------------------------------------------------------------

// SecurityReportFunc receives loud, human-readable security posture
// warnings (e.g. dev keyring in use) for startup/security reports.
type SecurityReportFunc func(msg string)

type localKEK struct {
	Current   uint32            `json:"current"`
	Versions  map[uint32]string `json:"versions"`  // version -> base64 32-byte KEK
	IndexKey  string            `json:"index_key"` // base64 32-byte blind-index MAC key
	CreatedAt time.Time         `json:"created_at"`

	// Decoded cache (dev keyring: material is already resident as the
	// base64 strings above; caching avoids re-decoding per operation).
	// Callers must NOT clear slices returned from the cache.
	decoded    map[uint32][]byte `json:"-"`
	idxDecoded []byte            `json:"-"`
}

type localKeyringFile struct {
	Keys       map[string]*localKEK `json:"keys"`
	Tombstones map[string]time.Time `json:"tombstones"`
}

// LocalKeyring is a dev-only Keyring: in-memory or 0600-file-backed.
type LocalKeyring struct {
	mu              sync.Mutex
	path            string // "" = in-memory
	report          SecurityReportFunc
	sink            SecurityEventSink
	requireExplicit bool
	keys            map[string]*localKEK
	tombstones      map[string]time.Time
	now             func() time.Time
}

// LocalKeyringOption configures a LocalKeyring.
type LocalKeyringOption func(*LocalKeyring)

// WithKeyringReportHook registers the SecurityReport hook invoked with
// the dev-only warning (and on key destruction).
func WithKeyringReportHook(fn SecurityReportFunc) LocalKeyringOption {
	return func(k *LocalKeyring) { k.report = fn }
}

// WithKeyringEventSink emits key.create/key.rotate/key.shred events.
func WithKeyringEventSink(s SecurityEventSink) LocalKeyringOption {
	return func(k *LocalKeyring) { k.sink = s }
}

// WithRequireExplicitKeys disables auto-creation on first WrapKey: keys
// must be created with CreateKey/EnsureKey first. Recommended even in dev
// so a typo'd tenant id fails instead of minting a fresh key.
func WithRequireExplicitKeys(v bool) LocalKeyringOption {
	return func(k *LocalKeyring) { k.requireExplicit = v }
}

func (k *LocalKeyring) warn(format string, args ...any) {
	msg := "vayu kavach: WARNING " + fmt.Sprintf(format, args...)
	log.Print(msg)
	if k.report != nil {
		k.report(msg)
	}
}

func (k *LocalKeyring) emit(kind, kekID string) {
	if k.sink == nil {
		return
	}
	// Best-effort at the keyring layer; Sealer.ShredSubject is the
	// fail-closed ledger path for shredding.
	_ = k.sink.AppendSecurityEvent(SecurityEvent{
		Time: k.now(), Kind: kind, Detail: map[string]string{"kek_id": kekID, "keyring": "local-dev"},
	})
}

// NewInMemoryKeyring returns a dev-only in-memory Keyring. Keys vanish on
// process exit; anything sealed under them becomes unrecoverable.
func NewInMemoryKeyring(opts ...LocalKeyringOption) *LocalKeyring {
	k := &LocalKeyring{keys: map[string]*localKEK{}, tombstones: map[string]time.Time{}, now: time.Now}
	for _, o := range opts {
		o(k)
	}
	k.warn("LocalKeyring (in-memory) in use: root keys are in-process and ephemeral — DEVELOPMENT ONLY, use a KMS/HSM Keyring in production")
	return k
}

// NewLocalKeyring returns a dev-only file-backed Keyring. The file (and
// its directory, if created) is 0600/0700; an existing file with looser
// permissions is refused rather than silently trusted.
func NewLocalKeyring(path string, opts ...LocalKeyringOption) (*LocalKeyring, error) {
	if path == "" {
		return nil, errors.New("vayu: LocalKeyring path is empty (use NewInMemoryKeyring for in-memory)")
	}
	k := &LocalKeyring{path: path, keys: map[string]*localKEK{}, tombstones: map[string]time.Time{}, now: time.Now}
	for _, o := range opts {
		o(k)
	}
	if err := k.load(); err != nil {
		return nil, err
	}
	k.warn("LocalKeyring (file %s) in use: root keys are stored on local disk — DEVELOPMENT ONLY, use a KMS/HSM Keyring in production", path)
	return k, nil
}

func (k *LocalKeyring) load() error {
	info, err := os.Stat(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("vayu: LocalKeyring file %s has permissions %04o, want 0600 or stricter; refusing to load root keys", k.path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(k.path)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	var f localKeyringFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return fmt.Errorf("vayu: LocalKeyring file %s is corrupt: %w", k.path, err)
	}
	if f.Keys != nil {
		k.keys = f.Keys
	}
	if f.Tombstones != nil {
		k.tombstones = f.Tombstones
	}
	return nil
}

// persistLocked atomically rewrites the key file (tmp + rename, 0600).
// Caller holds k.mu.
func (k *LocalKeyring) persistLocked() error {
	if k.path == "" {
		return nil
	}
	dir := filepath.Dir(k.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(localKeyringFile{Keys: k.keys, Tombstones: k.tombstones})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vayu-keyring-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, k.path)
}

func randomKey32() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// CreateKey creates a KEK for kekID. Re-creating a tombstoned (shredded)
// id is refused unless force is true — resurrection must be explicit,
// never a side effect of sealing new data under a shredded subject.
func (k *LocalKeyring) CreateKey(ctx context.Context, kekID string, force bool) error {
	if kekID == "" {
		return errors.New("vayu: empty kek id")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.keys[kekID]; ok {
		return nil
	}
	if _, dead := k.tombstones[kekID]; dead && !force {
		return fmt.Errorf("%w: %s", ErrKeyTombstoned, kekID)
	}
	kek, err := randomKey32()
	if err != nil {
		return err
	}
	defer clear(kek)
	idx, err := randomKey32()
	if err != nil {
		return err
	}
	defer clear(idx)
	k.keys[kekID] = &localKEK{
		Current:   1,
		Versions:  map[uint32]string{1: base64.StdEncoding.EncodeToString(kek)},
		IndexKey:  base64.StdEncoding.EncodeToString(idx),
		CreatedAt: k.now(),
	}
	delete(k.tombstones, kekID)
	if err := k.persistLocked(); err != nil {
		delete(k.keys, kekID)
		return err
	}
	k.emit("key.create", kekID)
	return nil
}

// EnsureKey creates kekID if absent; tombstoned ids are refused.
func (k *LocalKeyring) EnsureKey(ctx context.Context, kekID string) error {
	return k.CreateKey(ctx, kekID, false)
}

// kekLocked returns the decoded KEK for a version (0 = current) from
// the cache. Caller holds k.mu and must NOT clear the returned bytes.
func (k *LocalKeyring) kekLocked(kekID string, version uint32) ([]byte, uint32, error) {
	entry, ok := k.keys[kekID]
	if !ok {
		if _, dead := k.tombstones[kekID]; dead {
			return nil, 0, fmt.Errorf("%w: %s", ErrKeyDestroyed, kekID)
		}
		return nil, 0, fmt.Errorf("%w: %s", ErrKeyNotFound, kekID)
	}
	if version == 0 {
		version = entry.Current
	}
	if entry.decoded == nil {
		entry.decoded = map[uint32][]byte{}
	}
	if raw, ok := entry.decoded[version]; ok {
		return raw, version, nil
	}
	enc, ok := entry.Versions[version]
	if !ok {
		return nil, 0, fmt.Errorf("%w: %s version %d (retired or destroyed)", ErrKeyDestroyed, kekID, version)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(raw) != 32 {
		return nil, 0, fmt.Errorf("vayu: corrupt KEK material for %s", kekID)
	}
	entry.decoded[version] = raw
	return raw, version, nil
}

const wrapMagic = "VKW1"

func wrapAAD(kekID string, version uint32) []byte {
	return []byte("vayu-kavach-wrap/v1|" + kekID + "|" + strconv.FormatUint(uint64(version), 10))
}

// ensureKeyForUse auto-creates kekID on first use (dev convenience)
// unless it is tombstoned or explicit creation is required. Subject-only
// sealing still needs the tenant key for blind indexes, so WrapKey and
// BlindIndex share this path.
func (k *LocalKeyring) ensureKeyForUse(ctx context.Context, kekID string) error {
	k.mu.Lock()
	_, exists := k.keys[kekID]
	_, dead := k.tombstones[kekID]
	k.mu.Unlock()
	if exists {
		return nil
	}
	if dead {
		return fmt.Errorf("%w: %s", ErrKeyTombstoned, kekID)
	}
	if k.requireExplicit {
		return fmt.Errorf("%w: %s (explicit CreateKey required)", ErrKeyNotFound, kekID)
	}
	return k.CreateKey(ctx, kekID, false)
}

// WrapKey encrypts dek under the current version of kekID.
// Format: "VKW1" | version u32be | nonce 12 | AES-256-GCM(KEK, dek).
func (k *LocalKeyring) WrapKey(ctx context.Context, kekID string, dek []byte) ([]byte, error) {
	if len(dek) == 0 {
		return nil, errors.New("vayu: WrapKey with empty DEK")
	}
	if err := k.ensureKeyForUse(ctx, kekID); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	kek, version, err := k.kekLocked(kekID, 0)
	if err != nil {
		return nil, err
	}
	gcm, err := newAESGCM(kek)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(wrapMagic)+4+len(nonce)+len(dek)+gcm.Overhead())
	out = append(out, wrapMagic...)
	var vb [4]byte
	binary.BigEndian.PutUint32(vb[:], version)
	out = append(out, vb[:]...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, dek, wrapAAD(kekID, version))
	return out, nil
}

// UnwrapKey reverses WrapKey. After DestroyKey it always fails, which is
// what makes crypto-shredding hold against restored backups.
func (k *LocalKeyring) UnwrapKey(ctx context.Context, kekID string, wrapped []byte) ([]byte, error) {
	if len(wrapped) < len(wrapMagic)+4+12+16 || string(wrapped[:len(wrapMagic)]) != wrapMagic {
		return nil, ErrSealFormat
	}
	version := binary.BigEndian.Uint32(wrapped[len(wrapMagic):])
	nonce := wrapped[len(wrapMagic)+4 : len(wrapMagic)+4+12]
	ct := wrapped[len(wrapMagic)+4+12:]
	k.mu.Lock()
	defer k.mu.Unlock()
	kek, _, err := k.kekLocked(kekID, version)
	if err != nil {
		return nil, err
	}
	gcm, err := newAESGCM(kek)
	if err != nil {
		return nil, err
	}
	dek, err := gcm.Open(nil, nonce, ct, wrapAAD(kekID, version))
	if err != nil {
		return nil, ErrSealAuth
	}
	return dek, nil
}

// DestroyKey crypto-shreds kekID: all KEK versions and the blind-index
// key are zeroed/deleted and a tombstone prevents silent re-creation.
func (k *LocalKeyring) DestroyKey(ctx context.Context, kekID string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if entry, ok := k.keys[kekID]; ok {
		// Best-effort zeroing of decoded material; the authoritative
		// act is deletion + persisted tombstone.
		for v, enc := range entry.Versions {
			if raw, err := base64.StdEncoding.DecodeString(enc); err == nil {
				clear(raw)
			}
			entry.Versions[v] = ""
		}
		entry.IndexKey = ""
		for _, raw := range entry.decoded {
			clear(raw)
		}
		clear(entry.idxDecoded)
		delete(k.keys, kekID)
	}
	k.tombstones[kekID] = k.now()
	if err := k.persistLocked(); err != nil {
		return err
	}
	k.warn("LocalKeyring destroyed key %s (crypto-shred); data sealed under it is unrecoverable", kekID)
	k.emit("key.shred", kekID)
	return nil
}

// KeyVersion implements KeyVersioner.
func (k *LocalKeyring) KeyVersion(ctx context.Context, kekID string) (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	entry, ok := k.keys[kekID]
	if !ok {
		if _, dead := k.tombstones[kekID]; dead {
			return 0, fmt.Errorf("%w: %s", ErrKeyDestroyed, kekID)
		}
		return 0, fmt.Errorf("%w: %s", ErrKeyNotFound, kekID)
	}
	return entry.Current, nil
}

// RotateKey implements KeyRotator: a fresh KEK version becomes current.
// Old versions stay unwrap-only until RetireKeyVersion. The blind-index
// key deliberately does NOT rotate here — rotating it invalidates every
// stored index and requires a reindex pass.
func (k *LocalKeyring) RotateKey(ctx context.Context, kekID string) (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	entry, ok := k.keys[kekID]
	if !ok {
		return 0, fmt.Errorf("%w: %s", ErrKeyNotFound, kekID)
	}
	kek, err := randomKey32()
	if err != nil {
		return 0, err
	}
	defer clear(kek)
	next := entry.Current + 1
	entry.Versions[next] = base64.StdEncoding.EncodeToString(kek)
	entry.Current = next
	if err := k.persistLocked(); err != nil {
		delete(entry.Versions, next)
		entry.Current = next - 1
		return 0, err
	}
	k.emit("key.rotate", kekID)
	return next, nil
}

// RetireKeyVersion deletes an old KEK version after all DEKs have been
// re-wrapped (Sealer.RewrapField / SealedStore.RotateAll). The current
// version cannot be retired.
func (k *LocalKeyring) RetireKeyVersion(ctx context.Context, kekID string, version uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	entry, ok := k.keys[kekID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrKeyNotFound, kekID)
	}
	if version == entry.Current {
		return errors.New("vayu: cannot retire the current KEK version")
	}
	if _, ok := entry.Versions[version]; !ok {
		return fmt.Errorf("%w: %s version %d", ErrKeyNotFound, kekID, version)
	}
	delete(entry.Versions, version)
	if raw, ok := entry.decoded[version]; ok {
		clear(raw)
		delete(entry.decoded, version)
	}
	return k.persistLocked()
}

// BlindIndex implements BlindIndexer: HMAC-SHA256 under the per-key index
// key over field|value, truncated to truncBytes (8..32). See the leakage
// note on BlindIndexer.
func (k *LocalKeyring) BlindIndex(ctx context.Context, kekID, field string, value []byte, truncBytes int) ([]byte, error) {
	if truncBytes < 8 || truncBytes > sha256.Size {
		return nil, fmt.Errorf("vayu: blind index truncation %d out of range [8,%d]", truncBytes, sha256.Size)
	}
	if err := k.ensureKeyForUse(ctx, kekID); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	entry, ok := k.keys[kekID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, kekID)
	}
	if entry.idxDecoded == nil {
		raw, err := base64.StdEncoding.DecodeString(entry.IndexKey)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("vayu: corrupt blind-index key for %s", kekID)
		}
		entry.idxDecoded = raw
	}
	idxKey := entry.idxDecoded
	mac := hmac.New(sha256.New, idxKey)
	mac.Write([]byte("vayu-kavach-blind-index/v1|"))
	mac.Write([]byte(kekID))
	mac.Write([]byte{0})
	mac.Write([]byte(field))
	mac.Write([]byte{0})
	mac.Write(value)
	return mac.Sum(nil)[:truncBytes], nil
}

// KeyIDs lists live key ids (diagnostics/security report; no material).
func (k *LocalKeyring) KeyIDs() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	ids := make([]string, 0, len(k.keys))
	for id := range k.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

var (
	_ Keyring      = (*LocalKeyring)(nil)
	_ KeyVersioner = (*LocalKeyring)(nil)
	_ KeyRotator   = (*LocalKeyring)(nil)
	_ BlindIndexer = (*LocalKeyring)(nil)
)

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ---------------------------------------------------------------------------
// Sealer — envelope encryption for fields.
// ---------------------------------------------------------------------------

const sealMagic = "VKS1"

// Sealer seals/opens fields under per-tenant (optionally per-subject)
// KEKs. Safe for concurrent use.
type Sealer struct {
	kr            Keyring
	sink          SecurityEventSink
	requireSink   bool
	blindBytes    int
	coolingOff    time.Duration
	now           func() time.Time
	mu            sync.Mutex
	pendingShreds map[string]time.Time // kekID -> earliest shred time
}

// SealerOption configures a Sealer (every parameter configurable, no
// profile constructors).
type SealerOption func(*Sealer)

// WithSealEventSink sets the ledger sink for key.shred / key.rotate events.
func WithSealEventSink(s SecurityEventSink) SealerOption {
	return func(sr *Sealer) { sr.sink = s }
}

// WithSealRequireSink makes shredding fail closed when no sink is set:
// an unrecorded shred is not provable erasure.
func WithSealRequireSink(v bool) SealerOption {
	return func(sr *Sealer) { sr.requireSink = v }
}

// WithBlindIndexBytes sets blind-index truncation (default 16, range
// 8..32). Smaller = less equality leakage, more false positives.
func WithBlindIndexBytes(n int) SealerOption {
	return func(sr *Sealer) { sr.blindBytes = n }
}

// WithShredCoolingOff requires a delay between the first shred request
// and execution (key loss is data loss; cooling-off is the undo window).
func WithShredCoolingOff(d time.Duration) SealerOption {
	return func(sr *Sealer) { sr.coolingOff = d }
}

// WithSealClock injects a clock (tests).
func WithSealClock(fn func() time.Time) SealerOption {
	return func(sr *Sealer) { sr.now = fn }
}

// NewSealer builds a Sealer over any Keyring (LocalKeyring for dev,
// KMS/HSM/threshold broker in production).
func NewSealer(kr Keyring, opts ...SealerOption) (*Sealer, error) {
	if kr == nil {
		return nil, errors.New("vayu: NewSealer requires a Keyring")
	}
	s := &Sealer{kr: kr, blindBytes: 16, now: time.Now, pendingShreds: map[string]time.Time{}}
	for _, o := range opts {
		o(s)
	}
	if s.blindBytes < 8 || s.blindBytes > sha256.Size {
		return nil, fmt.Errorf("vayu: blind index bytes %d out of range [8,%d]", s.blindBytes, sha256.Size)
	}
	if s.coolingOff < 0 {
		return nil, errors.New("vayu: shred cooling-off must be >= 0")
	}
	return s, nil
}

// sealAAD is the unambiguous length-prefixed encoding of the design's
// tenant|subject|table|field|keyVersion binding. Length prefixes stop
// component-boundary confusion (tenant "a|b" vs tenant "a", table "b")
// that a literal pipe join would allow.
func sealAAD(tenant, subject, table, field string, keyVersion uint32) []byte {
	b := make([]byte, 0, 24+len(tenant)+len(subject)+len(table)+len(field)+16)
	b = append(b, "vayu-kavach-seal/v1"...)
	for _, part := range []string{tenant, subject, table, field} {
		b = append(b, '|')
		b = strconv.AppendInt(b, int64(len(part)), 10)
		b = append(b, ':')
		b = append(b, part...)
	}
	b = append(b, '|')
	b = strconv.AppendUint(b, uint64(keyVersion), 10)
	return b
}

func validateSealScope(tenant, table, field string) error {
	if tenant == "" || table == "" || field == "" {
		return errors.New("vayu: seal requires non-empty tenant, table and field")
	}
	return nil
}

func (s *Sealer) currentVersion(ctx context.Context, kekID string) uint32 {
	if kv, ok := s.kr.(KeyVersioner); ok {
		if v, err := kv.KeyVersion(ctx, kekID); err == nil && v != 0 {
			return v
		}
	}
	return 1
}

// SealField envelope-encrypts plaintext under the tenant KEK.
// Format: "VKS1" | alg 1 | keyVersion u32be | wrappedLen u16be |
// wrappedDEK | nonce 12 | AES-256-GCM(DEK, plaintext, AAD).
// A fresh random DEK per field means nonce reuse across fields is
// structurally impossible and shredding the KEK kills every DEK at once.
func (s *Sealer) SealField(ctx context.Context, tenant, table, field string, plaintext []byte) ([]byte, error) {
	return s.seal(ctx, tenant, "", table, field, plaintext)
}

// SealFieldForSubject seals under the per-subject KEK so the subject can
// later be crypto-shredded independently of the tenant.
func (s *Sealer) SealFieldForSubject(ctx context.Context, tenant, subject, table, field string, plaintext []byte) ([]byte, error) {
	if subject == "" {
		return nil, errors.New("vayu: SealFieldForSubject requires a subject")
	}
	return s.seal(ctx, tenant, subject, table, field, plaintext)
}

func (s *Sealer) seal(ctx context.Context, tenant, subject, table, field string, plaintext []byte) ([]byte, error) {
	if err := validateSealScope(tenant, table, field); err != nil {
		return nil, err
	}
	kekID := sealKEKID(tenant, subject)
	dek, err := randomKey32()
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	wrapped, err := s.kr.WrapKey(ctx, kekID, dek)
	if err != nil {
		return nil, err
	}
	if len(wrapped) > 0xffff {
		return nil, errors.New("vayu: wrapped DEK too large")
	}
	version := s.currentVersion(ctx, kekID)
	gcm, err := newAESGCM(dek)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(sealMagic)+1+4+2+len(wrapped)+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, sealMagic...)
	out = append(out, byte(SealAlgAES256GCM))
	var vb [4]byte
	binary.BigEndian.PutUint32(vb[:], version)
	out = append(out, vb[:]...)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(wrapped)))
	out = append(out, lb[:]...)
	out = append(out, wrapped...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, sealAAD(tenant, subject, table, field, version))
	return out, nil
}

type sealedParts struct {
	alg        SealAlg
	keyVersion uint32
	wrapped    []byte
	nonce      []byte
	ct         []byte
	headerLen  int // bytes before wrapped DEK
}

func parseSealed(sealed []byte) (sealedParts, error) {
	var p sealedParts
	const fixed = len(sealMagic) + 1 + 4 + 2
	if len(sealed) < fixed+12+16 || string(sealed[:len(sealMagic)]) != sealMagic {
		return p, ErrSealFormat
	}
	p.alg = SealAlg(sealed[len(sealMagic)])
	if p.alg != SealAlgAES256GCM {
		return p, fmt.Errorf("%w: alg %d", ErrSealAlgUnsupported, p.alg)
	}
	p.keyVersion = binary.BigEndian.Uint32(sealed[len(sealMagic)+1:])
	wlen := int(binary.BigEndian.Uint16(sealed[len(sealMagic)+5:]))
	p.headerLen = fixed
	if len(sealed) < fixed+wlen+12+16 {
		return p, ErrSealFormat
	}
	p.wrapped = sealed[fixed : fixed+wlen]
	p.nonce = sealed[fixed+wlen : fixed+wlen+12]
	p.ct = sealed[fixed+wlen+12:]
	return p, nil
}

// OpenField decrypts a field sealed with SealField. Transplanting the
// ciphertext to another tenant/table/field fails AAD authentication.
func (s *Sealer) OpenField(ctx context.Context, tenant, table, field string, sealed []byte) ([]byte, error) {
	return s.open(ctx, tenant, "", table, field, sealed)
}

// OpenFieldForSubject decrypts a field sealed for a subject.
func (s *Sealer) OpenFieldForSubject(ctx context.Context, tenant, subject, table, field string, sealed []byte) ([]byte, error) {
	if subject == "" {
		return nil, errors.New("vayu: OpenFieldForSubject requires a subject")
	}
	return s.open(ctx, tenant, subject, table, field, sealed)
}

func (s *Sealer) open(ctx context.Context, tenant, subject, table, field string, sealed []byte) ([]byte, error) {
	if err := validateSealScope(tenant, table, field); err != nil {
		return nil, err
	}
	p, err := parseSealed(sealed)
	if err != nil {
		return nil, err
	}
	dek, err := s.kr.UnwrapKey(ctx, sealKEKID(tenant, subject), p.wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	gcm, err := newAESGCM(dek)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, p.nonce, p.ct, sealAAD(tenant, subject, table, field, p.keyVersion))
	if err != nil {
		return nil, ErrSealAuth
	}
	return pt, nil
}

// RewrapField re-wraps the field's DEK under the current KEK version
// without re-encrypting the field (cheap rotation pass). The AAD
// keyVersion stays the seal-time version by design; use RotateField for
// a full re-seal under a fresh DEK.
func (s *Sealer) RewrapField(ctx context.Context, tenant, table, field string, sealed []byte) ([]byte, error) {
	return s.rewrap(ctx, tenant, "", sealed)
}

// RewrapFieldForSubject is RewrapField for subject-sealed fields.
func (s *Sealer) RewrapFieldForSubject(ctx context.Context, tenant, subject string, sealed []byte) ([]byte, error) {
	return s.rewrap(ctx, tenant, subject, sealed)
}

func (s *Sealer) rewrap(ctx context.Context, tenant, subject string, sealed []byte) ([]byte, error) {
	p, err := parseSealed(sealed)
	if err != nil {
		return nil, err
	}
	kekID := sealKEKID(tenant, subject)
	dek, err := s.kr.UnwrapKey(ctx, kekID, p.wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	wrapped, err := s.kr.WrapKey(ctx, kekID, dek)
	if err != nil {
		return nil, err
	}
	if len(wrapped) > 0xffff {
		return nil, errors.New("vayu: wrapped DEK too large")
	}
	out := make([]byte, 0, p.headerLen+len(wrapped)+len(p.nonce)+len(p.ct))
	out = append(out, sealed[:p.headerLen-2]...)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(wrapped)))
	out = append(out, lb[:]...)
	out = append(out, wrapped...)
	out = append(out, p.nonce...)
	out = append(out, p.ct...)
	return out, nil
}

// RotateField fully re-seals a field: fresh DEK, current KEK version,
// bumped AAD keyVersion.
func (s *Sealer) RotateField(ctx context.Context, tenant, table, field string, sealed []byte) ([]byte, error) {
	pt, err := s.OpenField(ctx, tenant, table, field, sealed)
	if err != nil {
		return nil, err
	}
	defer clear(pt)
	return s.SealField(ctx, tenant, table, field, pt)
}

// RotateTenantKey rotates the tenant KEK to a new version. Existing
// fields keep opening (old version is unwrap-only); run
// SealedStore.RotateAll / RewrapField to move DEKs, then retire the old
// version in the keyring.
func (s *Sealer) RotateTenantKey(ctx context.Context, tenant string) (uint32, error) {
	kr, ok := s.kr.(KeyRotator)
	if !ok {
		return 0, errors.New("vayu: keyring does not support key rotation")
	}
	v, err := kr.RotateKey(ctx, TenantKEKID(tenant))
	if err != nil {
		return 0, err
	}
	s.emit(ctx, SecurityEvent{Kind: "key.rotate", Tenant: tenant,
		Detail: map[string]string{"kek_id": TenantKEKID(tenant), "version": strconv.FormatUint(uint64(v), 10)}})
	return v, nil
}

// BlindIndex computes the tenant blind index for equality lookup on a
// field value. See BlindIndexer for the leakage budget.
func (s *Sealer) BlindIndex(ctx context.Context, tenant, field string, value []byte) ([]byte, error) {
	if tenant == "" || field == "" {
		return nil, errors.New("vayu: blind index requires tenant and field")
	}
	bi, ok := s.kr.(BlindIndexer)
	if !ok {
		return nil, ErrBlindIndexNoSupport
	}
	return bi.BlindIndex(ctx, TenantKEKID(tenant), field, value, s.blindBytes)
}

// BlindIndexHex is BlindIndex hex-encoded, for use as a storage key.
func (s *Sealer) BlindIndexHex(ctx context.Context, tenant, field string, value []byte) (string, error) {
	raw, err := s.BlindIndex(ctx, tenant, field, value)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func (s *Sealer) emit(ctx context.Context, ev SecurityEvent) error {
	if s.sink == nil {
		if s.requireSink {
			return ErrSealSinkRequired
		}
		return nil
	}
	if ev.Time.IsZero() {
		ev.Time = s.now()
	}
	return s.sink.AppendSecurityEvent(ev)
}

// ShredApproval is the threshold-approval hook for crypto-shredding. It
// must return nil only when the required quorum (e.g. m-of-n approvers,
// break-glass policy) has approved destroying this subject's key.
type ShredApproval func(ctx context.Context, tenant, subject string) error

// RequestSubjectShred records a shred request and returns the earliest
// time ShredSubject may execute (now + cooling-off). Approval is checked
// at request time and again at execution time.
func (s *Sealer) RequestSubjectShred(ctx context.Context, tenant, subject string, approval ShredApproval) (time.Time, error) {
	if tenant == "" || subject == "" {
		return time.Time{}, errors.New("vayu: shred requires tenant and subject")
	}
	if approval == nil {
		return time.Time{}, ErrShredApproval
	}
	if err := approval(ctx, tenant, subject); err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrShredApproval, err)
	}
	ready := s.now().Add(s.coolingOff)
	s.mu.Lock()
	s.pendingShreds[SubjectKEKID(tenant, subject)] = ready
	s.mu.Unlock()
	return ready, nil
}

// ShredSubject crypto-shreds a subject: the subject KEK is destroyed, so
// every field sealed for the subject — live, replicated, or restored
// from backup — becomes unrecoverable. Requires threshold approval;
// with a cooling-off configured, the first call records the request and
// returns ErrShredCoolingOff, and execution is refused until it elapses.
// A key.shred SecurityEvent is emitted to the configured sink; with
// WithSealRequireSink, no sink means no shred.
func (s *Sealer) ShredSubject(ctx context.Context, tenant, subject string, approval ShredApproval) error {
	if tenant == "" || subject == "" {
		return errors.New("vayu: shred requires tenant and subject")
	}
	if approval == nil {
		return ErrShredApproval
	}
	if s.requireSink && s.sink == nil {
		return ErrSealSinkRequired
	}
	if err := approval(ctx, tenant, subject); err != nil {
		return fmt.Errorf("%w: %v", ErrShredApproval, err)
	}
	kekID := SubjectKEKID(tenant, subject)
	if s.coolingOff > 0 {
		s.mu.Lock()
		ready, requested := s.pendingShreds[kekID]
		if !requested {
			ready = s.now().Add(s.coolingOff)
			s.pendingShreds[kekID] = ready
		}
		s.mu.Unlock()
		if s.now().Before(ready) {
			return fmt.Errorf("%w: %s ready at %s", ErrShredCoolingOff, kekID, ready.Format(time.RFC3339))
		}
	}
	if err := s.kr.DestroyKey(ctx, kekID); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.pendingShreds, kekID)
	s.mu.Unlock()
	// Key is already destroyed; a sink failure here is reported loudly
	// but cannot un-shred. Require-sink mode refuses upfront instead.
	if err := s.emit(ctx, SecurityEvent{
		Kind: "key.shred", Tenant: tenant, Subject: subject,
		Detail: map[string]string{"kek_id": kekID, "cooling_off": s.coolingOff.String()},
	}); err != nil {
		return fmt.Errorf("vayu: subject %s shredded but ledger append failed: %w", kekID, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// SecureBuffer — pooled buffers zeroed before reuse, so a buffer that
// held confidential/restricted plaintext cannot leak it to the next
// borrower through aliasing. Opt-in only; the lean path does not use it.
// ---------------------------------------------------------------------------

// SecureBuffer is a byte buffer borrowed from a SecureBufferPool.
// Release zeroes the full capacity before returning it to the pool.
type SecureBuffer struct {
	buf  []byte
	pool *SecureBufferPool
}

// SecureBufferPool pools SecureBuffers, discarding oversized ones.
type SecureBufferPool struct {
	pool      sync.Pool
	maxRetain int
}

// NewSecureBufferPool creates a pool retaining buffers up to maxRetain
// bytes of capacity (<=0 means 64KiB).
func NewSecureBufferPool(maxRetain int) *SecureBufferPool {
	if maxRetain <= 0 {
		maxRetain = 64 << 10
	}
	p := &SecureBufferPool{maxRetain: maxRetain}
	p.pool.New = func() any { return &SecureBuffer{pool: p} }
	return p
}

var defaultSecurePool = NewSecureBufferPool(0)

// Get borrows a zeroed buffer with at least minCap capacity, length 0.
func (p *SecureBufferPool) Get(minCap int) *SecureBuffer {
	b := p.pool.Get().(*SecureBuffer)
	if cap(b.buf) < minCap {
		clear(b.buf)
		b.buf = make([]byte, 0, minCap)
	}
	b.buf = b.buf[:0]
	return b
}

// GetSecureBuffer borrows from the default pool.
func GetSecureBuffer(minCap int) *SecureBuffer { return defaultSecurePool.Get(minCap) }

// Bytes returns the current contents. Do not retain past Release.
func (b *SecureBuffer) Bytes() []byte { return b.buf }

// Len returns the current length.
func (b *SecureBuffer) Len() int { return len(b.buf) }

// Write appends p (io.Writer).
func (b *SecureBuffer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	return len(p), nil
}

// Set replaces the contents with a copy of p.
func (b *SecureBuffer) Set(p []byte) {
	clear(b.buf)
	b.buf = append(b.buf[:0], p...)
}

// Reset zeroes the contents and truncates to length 0, keeping capacity.
func (b *SecureBuffer) Reset() {
	clear(b.buf[:cap(b.buf)])
	b.buf = b.buf[:0]
}

// Release zeroes the entire capacity and returns the buffer to its pool
// (or discards it if oversized). The buffer must not be used afterwards.
func (b *SecureBuffer) Release() {
	if b == nil {
		return
	}
	clear(b.buf[:cap(b.buf)])
	b.buf = b.buf[:0]
	if b.pool != nil && cap(b.buf) <= b.pool.maxRetain {
		b.pool.pool.Put(b)
	}
}
