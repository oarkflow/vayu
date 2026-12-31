package vayu

// Kavach P5: signed Merkle transparency ledger (RFC 6962-style tree).
//
// Opt-in only: nothing here runs unless an app constructs a
// TransparencyLedger and wires it as a SecurityEventSink.
//
// Tree definition (RFC 6962 §2.1): leaf hash = SHA-256(0x00 || leaf),
// node hash = SHA-256(0x01 || left || right), empty-tree root =
// SHA-256(""). The root is maintained incrementally with a frontier of
// complete subtree hashes (O(log n) per append); leaf hashes are kept
// so inclusion/consistency proofs can be generated. Proof generation
// recomputes subtree hashes from leaf hashes (O(n) worst case) — proof
// serving is not on the lean request path.
//
// Signed tree heads are Ed25519. Witnesses cosign a tree head only if
// it is consistent with the last head they cosigned (same size+root, or
// larger size with a valid consistency proof); anything else is treated
// as a fork and rejected.
//
// Persistence is an append-only JSON-lines file. Each line records the
// leaf, its hash and the root after appending; on open every line is
// re-verified (index sequence, leaf hash, root). That detects edits
// that do not also rewrite every subsequent root; detecting a full
// rewrite requires comparing against a signed/witnessed tree head,
// which is what witnesses are for.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// TrustRootKind names a class of published trust root.
type TrustRootKind string

const (
	TrustRootJWKS              TrustRootKind = "jwks"
	TrustRootECH               TrustRootKind = "ech"
	TrustRootOHTTP             TrustRootKind = "ohttp"
	TrustRootPrivacyPassIssuer TrustRootKind = "privacy-pass-issuer"
	TrustRootSVIDBundle        TrustRootKind = "svid-bundle"
	TrustRootReleaseKey        TrustRootKind = "release-key"
)

const trustRootEventKind = "trustroot.publish"

// LedgerConfig configures a TransparencyLedger. Every field is optional
// except that TreeHead requires Signer.
type LedgerConfig struct {
	// Signer is the Ed25519 key signing tree heads.
	Signer ed25519.PrivateKey
	// Path, when set, is the append-only persistence file. Existing
	// content is verified and replayed on open.
	Path string
	// FSync fsyncs the persistence file after every append.
	FSync bool
	// Witnesses are asked to cosign tree heads via CosignTreeHead.
	Witnesses []LedgerWitness
}

// LedgerOption configures a TransparencyLedger (config-func style).
type LedgerOption func(*LedgerConfig)

func WithLedgerSigner(k ed25519.PrivateKey) LedgerOption {
	return func(c *LedgerConfig) { c.Signer = k }
}
func WithLedgerPath(path string, fsync bool) LedgerOption {
	return func(c *LedgerConfig) { c.Path, c.FSync = path, fsync }
}
func WithLedgerWitnesses(w ...LedgerWitness) LedgerOption {
	return func(c *LedgerConfig) { c.Witnesses = append(c.Witnesses, w...) }
}

// TransparencyLedger is an append-only signed Merkle log of
// SecurityEvents (and raw leaves). Safe for concurrent use.
type TransparencyLedger struct {
	mu        sync.Mutex
	cfg       LedgerConfig
	leaves    [][]byte
	leafHash  [][32]byte
	frontier  map[int][32]byte // level -> complete subtree hash
	file      *os.File
	trustRoot map[string]trustRootRecord // kind+"\x00"+name -> latest
}

type trustRootRecord struct {
	value []byte
	index uint64
}

var _ SecurityEventSink = (*TransparencyLedger)(nil)

// NewTransparencyLedger opens (or creates) a ledger. If cfg.Path names
// an existing file it is verified and replayed; a verification failure
// is an error, never a silent truncation.
func NewTransparencyLedger(cfg LedgerConfig, opts ...LedgerOption) (*TransparencyLedger, error) {
	for _, o := range opts {
		o(&cfg)
	}
	if len(cfg.Signer) != 0 && len(cfg.Signer) != ed25519.PrivateKeySize {
		return nil, errors.New("vayu: ledger signer must be an Ed25519 private key")
	}
	l := &TransparencyLedger{cfg: cfg, frontier: map[int][32]byte{}, trustRoot: map[string]trustRootRecord{}}
	if cfg.Path != "" {
		if err := l.openFile(cfg.Path); err != nil {
			return nil, err
		}
	}
	return l, nil
}

type ledgerLine struct {
	Index    uint64 `json:"i"`
	Leaf     string `json:"leaf"`      // base64 raw leaf bytes
	LeafHash string `json:"leaf_hash"` // hex
	Root     string `json:"root"`      // hex root after this append
}

func (l *TransparencyLedger) openFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	l.file = f
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec ledgerLine
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("vayu: ledger file corrupt at index %d: %w", len(l.leaves), err)
		}
		leaf, err := base64.StdEncoding.DecodeString(rec.Leaf)
		if err != nil {
			return fmt.Errorf("vayu: ledger file corrupt at index %d: %w", len(l.leaves), err)
		}
		if rec.Index != uint64(len(l.leaves)) {
			return fmt.Errorf("vayu: ledger file index gap: got %d want %d", rec.Index, len(l.leaves))
		}
		h := ledgerLeafHash(leaf)
		if hex.EncodeToString(h[:]) != rec.LeafHash {
			return fmt.Errorf("vayu: ledger leaf %d hash mismatch (tampered?)", rec.Index)
		}
		l.appendLocked(leaf, h)
		root := l.rootLocked()
		if hex.EncodeToString(root[:]) != rec.Root {
			return fmt.Errorf("vayu: ledger root mismatch at index %d (tampered?)", rec.Index)
		}
	}
	return sc.Err()
}

// Close closes the persistence file, if any.
func (l *TransparencyLedger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func ledgerLeafHash(leaf []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(leaf)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func ledgerNodeHash(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// LedgerLeafHash exposes the RFC 6962 leaf hash for external verifiers.
func LedgerLeafHash(leaf []byte) []byte {
	h := ledgerLeafHash(leaf)
	return h[:]
}

// appendLocked adds a leaf to the in-memory tree (no persistence).
func (l *TransparencyLedger) appendLocked(leaf []byte, h [32]byte) uint64 {
	idx := uint64(len(l.leaves))
	l.leaves = append(l.leaves, append([]byte{}, leaf...))
	l.leafHash = append(l.leafHash, h)
	// Frontier update: merge complete subtrees.
	node, level := h, 0
	for {
		if left, ok := l.frontier[level]; ok {
			delete(l.frontier, level)
			node = ledgerNodeHash(left, node)
			level++
			continue
		}
		l.frontier[level] = node
		break
	}
	l.indexTrustRootLocked(leaf, idx)
	return idx
}

func (l *TransparencyLedger) indexTrustRootLocked(leaf []byte, idx uint64) {
	var ev SecurityEvent
	if json.Unmarshal(leaf, &ev) != nil || ev.Kind != trustRootEventKind {
		return
	}
	kind, name, val := ev.Detail["trust_root_kind"], ev.Detail["name"], ev.Detail["value"]
	if kind == "" || name == "" {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(val)
	if err != nil {
		return
	}
	l.trustRoot[kind+"\x00"+name] = trustRootRecord{value: raw, index: idx}
}

func (l *TransparencyLedger) rootLocked() [32]byte {
	if len(l.leaves) == 0 {
		return sha256.Sum256(nil)
	}
	// Fold frontier from smallest subtree up: equivalent to the
	// RFC 6962 split-at-largest-power-of-two recursion.
	var acc *[32]byte
	for level := 0; level < 64; level++ {
		h, ok := l.frontier[level]
		if !ok {
			continue
		}
		if acc == nil {
			c := h
			acc = &c
		} else {
			c := ledgerNodeHash(h, *acc)
			acc = &c
		}
	}
	return *acc
}

// AppendLeaf appends raw leaf bytes and returns the leaf index.
func (l *TransparencyLedger) AppendLeaf(leaf []byte) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	h := ledgerLeafHash(leaf)
	if l.file != nil {
		// Compute the post-append root without mutating first: apply,
		// then write; on write failure roll back by rebuilding state.
		idx := l.appendLocked(leaf, h)
		root := l.rootLocked()
		rec := ledgerLine{
			Index:    idx,
			Leaf:     base64.StdEncoding.EncodeToString(leaf),
			LeafHash: hex.EncodeToString(h[:]),
			Root:     hex.EncodeToString(root[:]),
		}
		line, err := json.Marshal(rec)
		if err == nil {
			_, err = l.file.Write(append(line, '\n'))
		}
		if err == nil && l.cfg.FSync {
			err = l.file.Sync()
		}
		if err != nil {
			l.rollbackLocked()
			return 0, fmt.Errorf("vayu: ledger persist: %w", err)
		}
		return idx, nil
	}
	return l.appendLocked(leaf, h), nil
}

// rollbackLocked removes the last leaf and rebuilds the frontier.
func (l *TransparencyLedger) rollbackLocked() {
	l.leaves = l.leaves[:len(l.leaves)-1]
	l.leafHash = l.leafHash[:len(l.leafHash)-1]
	l.frontier = map[int][32]byte{}
	l.trustRoot = map[string]trustRootRecord{}
	leaves, hashes := l.leaves, l.leafHash
	l.leaves, l.leafHash = nil, nil
	for i := range leaves {
		l.appendLocked(leaves[i], hashes[i])
	}
}

// Append records a SecurityEvent as a leaf (canonical JSON encoding).
func (l *TransparencyLedger) Append(ev SecurityEvent) (uint64, error) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	leaf, err := json.Marshal(ev)
	if err != nil {
		return 0, err
	}
	return l.AppendLeaf(leaf)
}

// AppendSecurityEvent implements SecurityEventSink.
func (l *TransparencyLedger) AppendSecurityEvent(ev SecurityEvent) error {
	_, err := l.Append(ev)
	return err
}

// Size returns the number of leaves.
func (l *TransparencyLedger) Size() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return uint64(len(l.leaves))
}

// Root returns the current Merkle root.
func (l *TransparencyLedger) Root() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.rootLocked()
	return r[:]
}

// Leaf returns a copy of leaf i.
func (l *TransparencyLedger) Leaf(i uint64) ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i >= uint64(len(l.leaves)) {
		return nil, false
	}
	return append([]byte{}, l.leaves[i]...), true
}

// PublishTrustRoot records a trust-root publication (JWKS, ECH config,
// OHTTP key config, Privacy Pass issuer key, ...) as a ledger entry so
// its history is transparency-logged. Latest publication wins on lookup.
func (l *TransparencyLedger) PublishTrustRoot(kind TrustRootKind, name string, value []byte) (uint64, error) {
	if kind == "" || name == "" {
		return 0, errors.New("vayu: trust root kind and name are required")
	}
	return l.Append(SecurityEvent{
		Kind:    trustRootEventKind,
		Subject: string(kind) + "/" + name,
		Detail: map[string]string{
			"trust_root_kind": string(kind),
			"name":            name,
			"value":           base64.StdEncoding.EncodeToString(value),
		},
	})
}

// LookupTrustRoot returns the latest published value and its leaf index.
func (l *TransparencyLedger) LookupTrustRoot(kind TrustRootKind, name string) ([]byte, uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.trustRoot[string(kind)+"\x00"+name]
	if !ok {
		return nil, 0, false
	}
	return append([]byte{}, rec.value...), rec.index, true
}

// ---- proofs ----

// subtreeRootLocked computes MTH over leaf hashes [lo,hi).
func (l *TransparencyLedger) subtreeRootLocked(lo, hi uint64) [32]byte {
	if hi-lo == 1 {
		return l.leafHash[lo]
	}
	k := largestPow2LessThan(hi - lo)
	return ledgerNodeHash(l.subtreeRootLocked(lo, lo+k), l.subtreeRootLocked(lo+k, hi))
}

func largestPow2LessThan(n uint64) uint64 {
	k := uint64(1)
	for k*2 < n {
		k *= 2
	}
	return k
}

// InclusionProof returns the RFC 6962 audit path for leaf index in the
// current tree.
func (l *TransparencyLedger) InclusionProof(index uint64) ([][]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := uint64(len(l.leaves))
	if index >= n {
		return nil, errors.New("vayu: inclusion proof index out of range")
	}
	var path [][32]byte
	var rec func(lo, hi uint64)
	rec = func(lo, hi uint64) {
		if hi-lo == 1 {
			return
		}
		k := largestPow2LessThan(hi - lo)
		if index < lo+k {
			rec(lo, lo+k)
			path = append(path, l.subtreeRootLocked(lo+k, hi))
		} else {
			rec(lo+k, hi)
			path = append(path, l.subtreeRootLocked(lo, lo+k))
		}
	}
	rec(0, n)
	return hashesToBytes(path), nil
}

// ConsistencyProof returns the RFC 6962 consistency proof between tree
// sizes first and second (first <= second <= current size).
func (l *TransparencyLedger) ConsistencyProof(first, second uint64) ([][]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if first > second || second > uint64(len(l.leaves)) {
		return nil, errors.New("vayu: consistency proof sizes out of range")
	}
	if first == 0 || first == second {
		return nil, nil
	}
	var proof [][32]byte
	var sub func(m, lo, hi uint64, complete bool)
	sub = func(m, lo, hi uint64, complete bool) {
		// RFC 6962 SUBPROOF(m, D_n) over range [lo,hi), m leaves in first tree.
		if m == hi-lo {
			if !complete {
				proof = append(proof, l.subtreeRootLocked(lo, hi))
			}
			return
		}
		k := largestPow2LessThan(hi - lo)
		if m <= k {
			sub(m, lo, lo+k, complete)
			proof = append(proof, l.subtreeRootLocked(lo+k, hi))
		} else {
			sub(m-k, lo+k, hi, false)
			proof = append(proof, l.subtreeRootLocked(lo, lo+k))
		}
	}
	sub(first, 0, second, true)
	return hashesToBytes(proof), nil
}

func hashesToBytes(hs [][32]byte) [][]byte {
	out := make([][]byte, len(hs))
	for i, h := range hs {
		c := h
		out[i] = c[:]
	}
	return out
}

// VerifyInclusionProof verifies an RFC 6962 inclusion proof
// independently of any ledger instance.
func VerifyInclusionProof(leafHash []byte, index, treeSize uint64, proof [][]byte, root []byte) bool {
	if len(leafHash) != 32 || len(root) != 32 || index >= treeSize {
		return false
	}
	fn, sn := index, treeSize-1
	var r [32]byte
	copy(r[:], leafHash)
	for _, p := range proof {
		if len(p) != 32 || sn == 0 {
			return false
		}
		var ph [32]byte
		copy(ph[:], p)
		if fn%2 == 1 || fn == sn {
			r = ledgerNodeHash(ph, r)
			for fn%2 == 0 && fn != 0 {
				fn /= 2
				sn /= 2
			}
		} else {
			r = ledgerNodeHash(r, ph)
		}
		fn /= 2
		sn /= 2
	}
	return sn == 0 && bytes.Equal(r[:], root)
}

// VerifyConsistencyProof verifies an RFC 6962 consistency proof
// between (first, firstRoot) and (second, secondRoot).
func VerifyConsistencyProof(first, second uint64, proof [][]byte, firstRoot, secondRoot []byte) bool {
	if first > second || len(firstRoot) != 32 || len(secondRoot) != 32 {
		return false
	}
	if first == 0 {
		return len(proof) == 0
	}
	if first == second {
		return len(proof) == 0 && bytes.Equal(firstRoot, secondRoot)
	}
	// RFC 6962 §2.1.4.2.
	nodes := proof
	if isPow2(first) {
		nodes = append([][]byte{firstRoot}, proof...)
	}
	if len(nodes) == 0 {
		return false
	}
	fn, sn := first-1, second-1
	for fn%2 == 1 {
		fn /= 2
		sn /= 2
	}
	var fr, sr [32]byte
	if len(nodes[0]) != 32 {
		return false
	}
	copy(fr[:], nodes[0])
	copy(sr[:], nodes[0])
	for _, p := range nodes[1:] {
		if len(p) != 32 || sn == 0 {
			return false
		}
		var ph [32]byte
		copy(ph[:], p)
		if fn%2 == 1 || fn == sn {
			fr = ledgerNodeHash(ph, fr)
			sr = ledgerNodeHash(ph, sr)
			for fn%2 == 0 && fn != 0 {
				fn /= 2
				sn /= 2
			}
		} else {
			sr = ledgerNodeHash(sr, ph)
		}
		fn /= 2
		sn /= 2
	}
	return sn == 0 && bytes.Equal(fr[:], firstRoot) && bytes.Equal(sr[:], secondRoot)
}

func isPow2(n uint64) bool { return n != 0 && n&(n-1) == 0 }

// ---- signed tree heads + witnesses ----

// SignedTreeHead is an Ed25519-signed (size, root, time) checkpoint.
type SignedTreeHead struct {
	TreeSize  uint64             `json:"tree_size"`
	RootHash  []byte             `json:"root_hash"`
	Timestamp time.Time          `json:"timestamp"`
	Signature []byte             `json:"signature,omitempty"`
	Witnesses []WitnessSignature `json:"witnesses,omitempty"`
}

// WitnessSignature is one witness cosignature over a tree head.
type WitnessSignature struct {
	Witness   string `json:"witness"`
	Signature []byte `json:"signature"`
}

func sthSigningBytes(sth SignedTreeHead) []byte {
	return []byte(fmt.Sprintf("vayu-kavach-sth-v1\n%d\n%s\n%d",
		sth.TreeSize, hex.EncodeToString(sth.RootHash), sth.Timestamp.UnixNano()))
}

// TreeHead returns a signed checkpoint of the current tree.
func (l *TransparencyLedger) TreeHead() (SignedTreeHead, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.cfg.Signer) == 0 {
		return SignedTreeHead{}, errors.New("vayu: ledger has no signer configured")
	}
	root := l.rootLocked()
	sth := SignedTreeHead{
		TreeSize:  uint64(len(l.leaves)),
		RootHash:  root[:],
		Timestamp: time.Now().UTC(),
	}
	sth.Signature = ed25519.Sign(l.cfg.Signer, sthSigningBytes(sth))
	return sth, nil
}

// VerifyTreeHead checks the ledger signature on a tree head.
func VerifyTreeHead(pub ed25519.PublicKey, sth SignedTreeHead) bool {
	return len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, sthSigningBytes(sth), sth.Signature)
}

// LedgerWitness cosigns tree heads after checking consistency with the
// last head it cosigned. A witness that cannot verify consistency must
// refuse: that refusal is the fork-detection mechanism.
type LedgerWitness interface {
	Name() string
	// LastSeen returns the last cosigned (size, root); ok=false if none.
	LastSeen() (size uint64, root []byte, ok bool)
	// Cosign checks sth against LastSeen using consistencyProof
	// (proof from LastSeen size to sth size; ignored for first/same)
	// and returns its cosignature, or an error on any inconsistency.
	Cosign(sth SignedTreeHead, consistencyProof [][]byte) (WitnessSignature, error)
}

// LocalWitness is the in-repo witness implementation (single process;
// a production witness runs independently and persists LastSeen).
type LocalWitness struct {
	name string
	key  ed25519.PrivateKey
	mu   sync.Mutex
	size uint64
	root []byte
	seen bool
}

func NewLocalWitness(name string, key ed25519.PrivateKey) *LocalWitness {
	return &LocalWitness{name: name, key: key}
}

func (w *LocalWitness) Name() string { return w.name }

// PublicKey returns the witness verification key.
func (w *LocalWitness) PublicKey() ed25519.PublicKey {
	return w.key.Public().(ed25519.PublicKey)
}

func (w *LocalWitness) LastSeen() (uint64, []byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.size, append([]byte{}, w.root...), w.seen
}

var ErrLedgerFork = errors.New("vayu: ledger fork detected (inconsistent tree head)")

func (w *LocalWitness) Cosign(sth SignedTreeHead, proof [][]byte) (WitnessSignature, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen {
		switch {
		case sth.TreeSize < w.size:
			return WitnessSignature{}, fmt.Errorf("%w: size regressed %d -> %d", ErrLedgerFork, w.size, sth.TreeSize)
		case sth.TreeSize == w.size:
			if !bytes.Equal(sth.RootHash, w.root) {
				return WitnessSignature{}, fmt.Errorf("%w: same size %d, different root", ErrLedgerFork, w.size)
			}
		default:
			if !VerifyConsistencyProof(w.size, sth.TreeSize, proof, w.root, sth.RootHash) {
				return WitnessSignature{}, fmt.Errorf("%w: consistency proof %d -> %d invalid", ErrLedgerFork, w.size, sth.TreeSize)
			}
		}
	}
	sig := ed25519.Sign(w.key, append([]byte("vayu-kavach-witness-v1\n"), sthSigningBytes(sth)...))
	w.size, w.root, w.seen = sth.TreeSize, append([]byte{}, sth.RootHash...), true
	return WitnessSignature{Witness: w.name, Signature: sig}, nil
}

// VerifyWitnessSignature checks a witness cosignature on a tree head.
func VerifyWitnessSignature(pub ed25519.PublicKey, sth SignedTreeHead, ws WitnessSignature) bool {
	return len(pub) == ed25519.PublicKeySize &&
		ed25519.Verify(pub, append([]byte("vayu-kavach-witness-v1\n"), sthSigningBytes(sth)...), ws.Signature)
}

// CosignTreeHead asks every configured witness to cosign sth, supplying
// each with the consistency proof from its last-seen size. It returns
// the head with witness signatures attached, or the first witness error
// (a fork refusal aborts cosigning).
func (l *TransparencyLedger) CosignTreeHead(sth SignedTreeHead) (SignedTreeHead, error) {
	out := sth
	out.Witnesses = append([]WitnessSignature{}, sth.Witnesses...)
	for _, w := range l.cfg.Witnesses {
		var proof [][]byte
		if size, _, ok := w.LastSeen(); ok && size < sth.TreeSize {
			p, err := l.ConsistencyProof(size, sth.TreeSize)
			if err != nil {
				return SignedTreeHead{}, err
			}
			proof = p
		}
		ws, err := w.Cosign(sth, proof)
		if err != nil {
			return SignedTreeHead{}, err
		}
		out.Witnesses = append(out.Witnesses, ws)
	}
	return out, nil
}

// CheckTreeHeadFork reports whether two signed heads are provably
// inconsistent given a consistency proof from the smaller to the larger
// (proof may be nil when sizes are equal). Returns ErrLedgerFork-wrapped
// error on inconsistency, nil when consistent or unprovable-but-equal.
func CheckTreeHeadFork(a, b SignedTreeHead, proof [][]byte) error {
	if a.TreeSize == b.TreeSize {
		if !bytes.Equal(a.RootHash, b.RootHash) {
			return fmt.Errorf("%w: size %d has two roots", ErrLedgerFork, a.TreeSize)
		}
		return nil
	}
	small, big := a, b
	if small.TreeSize > big.TreeSize {
		small, big = b, a
	}
	if !VerifyConsistencyProof(small.TreeSize, big.TreeSize, proof, small.RootHash, big.RootHash) {
		return fmt.Errorf("%w: no valid consistency proof %d -> %d", ErrLedgerFork, small.TreeSize, big.TreeSize)
	}
	return nil
}
