package vayu

// Cap wire format (version 1), compact and bounded:
//
//	token   = "vc1m." b64(payload)              ; HMAC macaroon chain
//	        | "vc1e." b64(payload) ["." b64(seed)] ; Ed25519 chain
//	payload = 0x01 uvarint(len(keyID)) keyID block+
//	block   = uvarint(len(blockBytes)) blockBytes sig
//	blockBytes = uvarint(caveatCount) caveat* [nextPub 32B, Ed25519 only]
//	caveat  = kindByte value   ; closed typed set, see caveatKind
//	sig     = 32B HMAC-SHA256 | 64B Ed25519
//
// HMAC chain: sig0 = HMAC(key, rootInput); sigN = HMAC(sigN-1,
// attenuateInput). The holder knows the last signature, so attenuation
// is offline; Verify re-folds every caveat with the narrowing rules, so
// a hand-crafted widening block is rejected even with a valid chain.
//
// Ed25519 chain (Biscuit-style, no Datalog): each block names the next
// ephemeral public key and is signed by the previous key (root by the
// issuer). The current ephemeral seed travels in the token's third
// segment in-process so the holder can attenuate offline; Cap.Token()
// strips it for presentation, and a presented token without the seed
// can be verified but not attenuated. Leaking the seed only lets the
// holder narrow further — never widen.
//
// Parsing is bounded: token size, block count, caveat count and string
// lengths are capped before allocation-heavy work; unknown caveat
// kinds, duplicate kinds in a block, root-only kinds in attenuation
// blocks and trailing bytes are all rejected.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unsafe"
)

const (
	capPrefixHMAC = "vc1m."
	capPrefixEd   = "vc1e."
	capWireV1     = 0x01
)

var capDomain = []byte("vayu-cap-v1\x00")

// Mint creates a cap from claims. ID is generated when empty (a
// caller-supplied ID must be unique per issuer: the wire use registry
// and denylist key on it); Epoch is
// stamped with the current epoch for the tenant (an explicit stale or
// future epoch is rejected); a zero ExpiresAt gets the issuer's
// default TTL and expiry beyond the issuer's max TTL is rejected.
// Minting requires the HMAC key or Ed25519 private key — verify-only
// issuers return ErrCapVerifyOnly.
func (iss *CapIssuer) Mint(claims CapClaims) (Cap, error) {
	return iss.mint(claims, false)
}

func (iss *CapIssuer) mint(claims CapClaims, canary bool) (Cap, error) {
	if iss.mode == capModeHMAC && len(iss.hmacKey) == 0 {
		return Cap{}, ErrCapVerifyOnly
	}
	if iss.mode == capModeEd25519 && len(iss.edPriv) == 0 {
		return Cap{}, ErrCapVerifyOnly
	}
	now := iss.clock()
	if claims.ID == "" {
		id, err := randomCapID()
		if err != nil {
			return Cap{}, err
		}
		claims.ID = id
	}
	current := iss.Epoch(claims.Tenant)
	if claims.Epoch == 0 {
		claims.Epoch = current
	} else if claims.Epoch != current {
		return Cap{}, fmt.Errorf("%w: epoch %d is not current epoch %d", ErrCapInvalid, claims.Epoch, current)
	}
	if claims.ExpiresAt.IsZero() {
		claims.ExpiresAt = now.Add(iss.defaultTTL)
	}
	if !claims.ExpiresAt.After(now) {
		return Cap{}, fmt.Errorf("%w: exp %s is not in the future", ErrCapInvalid, claims.ExpiresAt)
	}
	if !canary && iss.maxTTL > 0 && claims.ExpiresAt.Sub(now) > iss.maxTTL {
		return Cap{}, fmt.Errorf("%w: ttl %s exceeds max %s", ErrCapInvalid, claims.ExpiresAt.Sub(now), iss.maxTTL)
	}
	if err := validateClaims(claims); err != nil {
		return Cap{}, err
	}

	caveats := rootCaveats(claims, canary)
	var blockBytes, sig, seed []byte
	var err error
	switch iss.mode {
	case capModeHMAC:
		blockBytes = encodeBlock(caveats, nil)
		sum := hmacRootPads(iss.hmacPads, iss.hmacKey, iss.mode, iss.keyID, blockBytes)
		sig = sum[:]
	case capModeEd25519:
		var pub ed25519.PublicKey
		pub, seed, err = newEphemeral()
		if err != nil {
			return Cap{}, err
		}
		blockBytes = encodeBlock(caveats, pub)
		var inbuf [1024]byte
		sig = ed25519.Sign(iss.edPriv, appendRootSignInput(inbuf[:0], iss.mode, iss.keyID, blockBytes))
	}
	payload := encodePayload(iss.keyID, [][]byte{blockBytes}, [][]byte{sig})
	token := iss.tokenString(payload, seed)

	if err := iss.emit(SecurityEvent{
		Kind:    "cap.mint",
		Tenant:  claims.Tenant,
		Subject: claims.Subject,
		Detail: map[string]string{
			"id": claims.ID, "action": claims.Action, "resource": claims.Resource,
			"key_id": iss.keyID, "canary": fmt.Sprint(canary),
		},
	}); err != nil {
		return Cap{}, err
	}
	return Cap{
		token:  token,
		claims: claims,
		issuer: iss,
		uses:   &capUseCounter{},
		canary: canary,
	}, nil
}

// Verify parses and verifies a wire token: bounded parse, signature
// chain, monotonic narrowing fold, epoch/denylist, expiry/nbf. It does
// not consume a use and does not check scope — Require does both.
// Presenting a canary token fires canary.present and returns
// ErrCapCanary even if the canary is expired or revoked (after the
// signature chain verifies, so forged garbage cannot raise the alarm).
func (iss *CapIssuer) Verify(token string) (Cap, error) {
	return iss.verifyAt(token, iss.clock())
}

// verifyAt is Verify against a caller-supplied now (Require reads the
// clock once for verify+spec-check+consume). One now per verification
// also makes fold/expiry/revocation mutually consistent; previously
// each step re-read the clock, so a token expiring mid-verify could
// be judged against two different instants.
func (iss *CapIssuer) verifyAt(token string, now time.Time) (Cap, error) {
	// Single-pass verify: bounded structural scan (lengths only),
	// signature chain, then caveat parse+fold. Caveats are not
	// parsed until the chain verifies, so unauthenticated bytes
	// never reach the fold; a malformed caveat under a bad
	// signature reports ErrCapSignature. No caveat/block slices
	// are allocated: block refs live in a stack array and claims
	// strings alias the decoded payload (the one allocation).
	var blockBuf [8]capBlockRef
	scan, err := scanCapToken(token, iss.maxTokenBytes, iss.maxCaveats, blockBuf[:0])
	if err != nil {
		return Cap{}, err
	}
	if scan.mode != iss.mode {
		return Cap{}, fmt.Errorf("%w: token mode does not match issuer", ErrCapInvalid)
	}
	if err := iss.verifyChainRefs(&scan); err != nil {
		return Cap{}, err
	}
	claims, canary, err := foldScanned(&scan, iss.maxCaveats, now)
	if err != nil {
		return Cap{}, err
	}
	cap := Cap{token: token, claims: claims, issuer: iss, canary: canary}
	if canary {
		cap.fireCanary("verify")
		return Cap{}, ErrCapCanary
	}
	if err := iss.checkRevokedAt(claims, now); err != nil {
		return Cap{}, err
	}
	if !claims.NotBefore.IsZero() && now.Before(claims.NotBefore) {
		return Cap{}, ErrCapNotYetValid
	}
	if claims.ExpiresAt.IsZero() || !now.Before(claims.ExpiresAt) {
		return Cap{}, ErrCapExpired
	}
	return cap, nil
}

// Attenuate narrows cap offline by appending one signed caveat block.
// Widening any dimension — broader action/resource, different
// tenant/audience/subject/purpose/src/pop, later expiry, earlier nbf,
// higher or unlimited-ised limits — is rejected with ErrCapWidening.
// ID, epoch and canary have no caveat constructors and cannot change.
// Ed25519 caps attenuate only while they carry their delegation seed
// (in-process caps and tokens presented with the seed segment);
// a stripped presentation token returns ErrCapNoDelegation.
func (cap Cap) Attenuate(caveats ...Caveat) (Cap, error) {
	if !cap.Valid() {
		return Cap{}, ErrCapInvalid
	}
	if len(caveats) == 0 {
		return cap, nil
	}
	if cap.issuer == nil {
		return Cap{}, ErrCapNoIssuer
	}
	iss := cap.issuer
	now := cap.now()

	resolved := make([]Caveat, len(caveats))
	claims := cap.claims
	var seen uint32
	for i, cav := range caveats {
		if cav.kind == cavExpiresAt && cav.d != 0 {
			cav.t = now.Add(cav.d)
			cav.d = 0
		}
		if cav.kind >= 32 || seen&(1<<cav.kind) != 0 {
			return Cap{}, fmt.Errorf("%w: duplicate %s caveat", ErrCapInvalid, cav.kind.name())
		}
		seen |= 1 << cav.kind
		if err := applyCaveat(&claims, cav, now); err != nil {
			return Cap{}, err
		}
		resolved[i] = cav
	}

	if err := validateClaims(claims); err != nil {
		return Cap{}, err
	}
	parsed, err := parseCapToken(cap.token, iss.maxTokenBytes, iss.maxCaveats)
	if err != nil {
		return Cap{}, err
	}
	if totalCaveats(&parsed)+len(resolved) > iss.maxCaveats {
		return Cap{}, fmt.Errorf("%w: caveat count exceeds %d", ErrCapInvalid, iss.maxCaveats)
	}

	var blockBytes, sig, seed []byte
	switch iss.mode {
	case capModeHMAC:
		blockBytes = encodeBlock(resolved, nil)
		lastSig := parsed.blocks[len(parsed.blocks)-1].sig
		sum := hmacAttenuate(lastSig, blockBytes)
		sig = sum[:]
	case capModeEd25519:
		if len(parsed.seed) != ed25519.SeedSize {
			return Cap{}, ErrCapNoDelegation
		}
		var pub ed25519.PublicKey
		pub, seed, err = newEphemeral()
		if err != nil {
			return Cap{}, err
		}
		blockBytes = encodeBlock(resolved, pub)
		priv := ed25519.NewKeyFromSeed(parsed.seed)
		var inbuf [1024]byte
		sig = ed25519.Sign(priv, appendAttenuateSignInput(inbuf[:0], blockBytes))
	}

	blocks := make([][]byte, 0, len(parsed.blocks)+1)
	sigs := make([][]byte, 0, len(parsed.blocks)+1)
	for _, b := range parsed.blocks {
		blocks = append(blocks, b.raw)
		sigs = append(sigs, b.sig)
	}
	blocks = append(blocks, blockBytes)
	sigs = append(sigs, sig)
	payload := encodePayload(parsed.keyID, blocks, sigs)
	if len(payload) > iss.maxTokenBytes {
		return Cap{}, fmt.Errorf("%w: attenuated token exceeds %d bytes", ErrCapInvalid, iss.maxTokenBytes)
	}
	return Cap{
		token:  iss.tokenString(payload, seed),
		claims: claims,
		issuer: iss,
		uses:   cap.uses, // shared lineage budget
		canary: cap.canary,
	}, nil
}

func (iss *CapIssuer) tokenString(payload, seed []byte) string {
	enc := base64.RawURLEncoding
	if iss.mode == capModeHMAC {
		return capPrefixHMAC + enc.EncodeToString(payload)
	}
	tok := capPrefixEd + enc.EncodeToString(payload)
	if len(seed) > 0 {
		tok += "." + enc.EncodeToString(seed)
	}
	return tok
}

func newEphemeral() (ed25519.PublicKey, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return pub, priv.Seed(), nil
}

// hmacSign is HMAC-SHA256(key, msg). Kept for mint/test construction;
// the verify path uses hmacRoot/hmacAttenuate to avoid building the
// sign input at all.
func hmacSign(key, msg []byte) []byte {
	sum := hmacSHA256(key, msg, nil)
	return sum[:]
}

func appendRootSignInput(buf []byte, mode capMode, keyID string, blockBytes []byte) []byte {
	buf = append(buf, capDomain...)
	buf = append(buf, byte(mode))
	buf = append(buf, keyID...)
	buf = append(buf, 0)
	buf = append(buf, blockBytes...)
	return buf
}

func rootSignInput(mode capMode, keyID string, blockBytes []byte) []byte {
	return appendRootSignInput(make([]byte, 0, len(capDomain)+1+len(keyID)+1+len(blockBytes)), mode, keyID, blockBytes)
}

func appendAttenuateSignInput(buf []byte, blockBytes []byte) []byte {
	buf = append(buf, capDomain...)
	buf = append(buf, "attenuate\x00"...)
	buf = append(buf, blockBytes...)
	return buf
}

func attenuateSignInput(blockBytes []byte) []byte {
	return appendAttenuateSignInput(make([]byte, 0, len(capDomain)+10+len(blockBytes)), blockBytes)
}

// hmacRoot is HMAC-SHA256 over rootSignInput(mode, keyID, raw)
// computed in a stack buffer: crypto/hmac.New + two sha256 digests +
// Sum + the sign-input slice were ~5 allocs per block on Verify.
func hmacRoot(key []byte, mode capMode, keyID string, raw []byte) [32]byte {
	var head [12 + 1 + 64 + 1]byte // 12 = len(capDomain) // keyID is bounded to 64 at parse; mint keyIDs may exceed, handled below
	n := copy(head[:], capDomain)
	head[n] = byte(mode)
	n++
	if len(keyID) > 64 {
		// Unbounded mint-side keyID: fall back to the allocating path.
		return hmacSHA256(key, rootSignInput(mode, keyID, raw), nil)
	}
	n += copy(head[n:], keyID)
	head[n] = 0
	n++
	return hmacSHA256(key, head[:n], raw)
}

// hmacAttenuate is HMAC-SHA256 over attenuateSignInput(raw).
func hmacAttenuate(key, raw []byte) [32]byte {
	var head [12 + 10]byte // 12 = len(capDomain)
	n := copy(head[:], capDomain)
	n += copy(head[n:], "attenuate\x00")
	return hmacSHA256(key, head[:n], raw)
}

// hmacSHA256 computes HMAC-SHA256(key, p1||p2) per RFC 2104 with a
// stack buffer (heap only when the message exceeds it, i.e. a block
// near the token-size bound). Byte-identical to crypto/hmac with
// sha256.New — pinned by TestCapHMACMatchesStdlib including >64-byte
// keys and the heap fallback. Callers compare with
// subtle.ConstantTimeCompare.
func hmacSHA256(key, p1, p2 []byte) [32]byte {
	var keyBlock [64]byte
	if len(key) > 64 {
		kh := sha256.Sum256(key)
		copy(keyBlock[:], kh[:])
	} else {
		copy(keyBlock[:], key)
	}
	total := 64 + len(p1) + len(p2)
	var stack [1024]byte
	buf := stack[:0]
	if total > len(stack) {
		buf = make([]byte, 0, total)
	}
	for i := range keyBlock {
		keyBlock[i] ^= 0x36
	}
	buf = append(buf, keyBlock[:]...)
	buf = append(buf, p1...)
	buf = append(buf, p2...)
	inner := sha256.Sum256(buf)
	// Reuse the pad slot: opad = ipad ^ (0x36^0x5c).
	for i := 0; i < 64; i++ {
		buf[i] ^= 0x6a
	}
	buf = append(buf[:64], inner[:]...)
	return sha256.Sum256(buf[:96])
}

// hmacPadState holds marshaled SHA-256 midstates after absorbing
// the HMAC ipad/opad blocks for one key. Cloning a midstate via
// UnmarshalBinary saves re-compressing both 64-byte pad blocks on
// every root verify/mint (measured 660->406ns per HMAC, 0 allocs).
// The states are key-equivalent: process-local, never persisted.
type hmacPadState struct {
	ipad []byte
	opad []byte
}

func newHMACPadState(key []byte) hmacPadState {
	var kb [64]byte
	if len(key) > 64 {
		kh := sha256.Sum256(key)
		copy(kb[:], kh[:])
	} else {
		copy(kb[:], key)
	}
	mk := func(pad byte) []byte {
		var block [64]byte
		for i := range kb {
			block[i] = kb[i] ^ pad
		}
		d := sha256.New()
		d.Write(block[:])
		st, err := d.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			return nil // unreachable for sha256; caller falls back
		}
		return st
	}
	return hmacPadState{ipad: mk(0x36), opad: mk(0x5c)}
}

// hmacWithPads is HMAC-SHA256(padKey, p1||p2) from precomputed pad
// midstates. Byte-identical to hmacSHA256 with the same key —
// pinned by TestCapHMACMatchesStdlib.
func hmacWithPads(pads hmacPadState, p1, p2 []byte) [32]byte {
	d := sha256.New()
	// UnmarshalBinary cannot fail on states newHMACPadState made;
	// if it ever did, the digest would be wrong and verification
	// would fail closed (signature mismatch), never accept.
	_ = d.(encoding.BinaryUnmarshaler).UnmarshalBinary(pads.ipad)
	d.Write(p1)
	d.Write(p2)
	var inner [32]byte
	d.Sum(inner[:0])
	d2 := sha256.New()
	_ = d2.(encoding.BinaryUnmarshaler).UnmarshalBinary(pads.opad)
	d2.Write(inner[:])
	var out [32]byte
	d2.Sum(out[:0])
	return out
}

func hmacRootPads(pads hmacPadState, key []byte, mode capMode, keyID string, raw []byte) [32]byte {
	if pads.ipad == nil {
		return hmacRoot(key, mode, keyID, raw) // unreachable; see mk
	}
	var head [12 + 1 + 64 + 1]byte
	n := copy(head[:], capDomain)
	head[n] = byte(mode)
	n++
	if len(keyID) > 64 {
		return hmacWithPads(pads, rootSignInput(mode, keyID, nil), raw)
	}
	n += copy(head[n:], keyID)
	head[n] = 0
	n++
	return hmacWithPads(pads, head[:n], raw)
}

func (iss *CapIssuer) verifyChain(p *parsedCapToken) error {
	switch iss.mode {
	case capModeHMAC:
		// Current-key fast path: NewHMACCapIssuer always registers
		// hmacKeys[keyID] = hmacKey (overwriting any previous-key
		// option with the same ID), so equality selects the same key
		// the map would. Rotation tokens take the map path.
		key := iss.hmacKey
		if p.keyID != iss.keyID {
			var ok bool
			key, ok = iss.hmacKeys[p.keyID]
			if !ok {
				return fmt.Errorf("%w: unknown key id", ErrCapSignature)
			}
		}
		// Root input binds mode+keyID; rebuild with the token's keyID
		// (== a known key) rather than the issuer's current keyID.
		expect := hmacRoot(key, iss.mode, p.keyID, p.blocks[0].raw)
		if subtle.ConstantTimeCompare(expect[:], p.blocks[0].sig) != 1 {
			return ErrCapSignature
		}
		prev := p.blocks[0].sig
		for _, b := range p.blocks[1:] {
			expect = hmacAttenuate(prev, b.raw)
			if subtle.ConstantTimeCompare(expect[:], b.sig) != 1 {
				return ErrCapSignature
			}
			prev = b.sig
		}
		return nil
	case capModeEd25519:
		pub := iss.edPub
		if p.keyID != iss.keyID {
			var ok bool
			pub, ok = iss.edPubs[p.keyID]
			if !ok {
				return fmt.Errorf("%w: unknown key id", ErrCapSignature)
			}
		}
		var inbuf [1024]byte
		input := appendRootSignInput(inbuf[:0], iss.mode, p.keyID, p.blocks[0].raw)
		if !ed25519.Verify(pub, input, p.blocks[0].sig) {
			return ErrCapSignature
		}
		prevPub := p.blocks[0].nextPub
		for _, b := range p.blocks[1:] {
			input = appendAttenuateSignInput(input[:0], b.raw)
			if !ed25519.Verify(ed25519.PublicKey(prevPub), input, b.sig) {
				return ErrCapSignature
			}
			prevPub = b.nextPub
		}
		return nil
	}
	return ErrCapInvalid
}

// ---- single-pass verify: structural scan -> chain -> fold ----

type capBlockRef struct {
	raw     []byte
	sig     []byte
	nextPub []byte // Ed25519 only
}

type capScan struct {
	mode   capMode
	keyID  string
	seed   []byte
	blocks []capBlockRef
}

// scanCapToken does the bounded structural parse only: prefix,
// base64, version, keyID, block lengths and signatures. Caveat
// bytes are not interpreted here; foldScanned parses them after
// the signature chain verifies. Bounds and error shapes match
// parseCapToken for every structural defect. buf is caller stack
// storage for block refs (grows to heap only past its capacity).
func scanCapToken(token string, maxTokenBytes, maxCaveats int, buf []capBlockRef) (capScan, error) {
	if maxTokenBytes <= 0 {
		maxTokenBytes = defaultCapMaxTokenBytes
	}
	if maxCaveats <= 0 {
		maxCaveats = defaultCapMaxCaveats
	}
	if len(token) == 0 || len(token) > 2*maxTokenBytes+256 {
		return capScan{}, fmt.Errorf("%w: token size out of bounds", ErrCapInvalid)
	}
	var mode capMode
	var rest string
	switch {
	case strings.HasPrefix(token, capPrefixHMAC):
		mode, rest = capModeHMAC, token[len(capPrefixHMAC):]
	case strings.HasPrefix(token, capPrefixEd):
		mode, rest = capModeEd25519, token[len(capPrefixEd):]
	default:
		return capScan{}, fmt.Errorf("%w: unknown token prefix", ErrCapInvalid)
	}
	var seed []byte
	if i := strings.IndexByte(rest, '.'); i >= 0 {
		if mode != capModeEd25519 {
			return capScan{}, fmt.Errorf("%w: unexpected token segment", ErrCapInvalid)
		}
		sd, err := base64.RawURLEncoding.DecodeString(rest[i+1:])
		if err != nil || len(sd) != ed25519.SeedSize {
			return capScan{}, fmt.Errorf("%w: malformed delegation segment", ErrCapInvalid)
		}
		seed = sd
		rest = rest[:i]
	}
	payload, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return capScan{}, fmt.Errorf("%w: token encoding", ErrCapInvalid)
	}
	if len(payload) == 0 || len(payload) > maxTokenBytes {
		return capScan{}, fmt.Errorf("%w: payload size out of bounds", ErrCapInvalid)
	}
	r := capReader{b: payload}
	version, ok := r.byte_()
	if !ok || version != capWireV1 {
		return capScan{}, fmt.Errorf("%w: unsupported token version", ErrCapInvalid)
	}
	keyIDLen, ok := r.uvarint()
	if !ok || keyIDLen == 0 || keyIDLen > 64 {
		return capScan{}, fmt.Errorf("%w: key id length", ErrCapInvalid)
	}
	keyIDBytes, ok := r.bytes(int(keyIDLen))
	if !ok || !validCapBytes(keyIDBytes) {
		return capScan{}, fmt.Errorf("%w: key id", ErrCapInvalid)
	}
	sigLen := 32
	if mode == capModeEd25519 {
		sigLen = ed25519.SignatureSize
	}
	scan := capScan{mode: mode, keyID: capWireString(keyIDBytes), seed: seed, blocks: buf}
	for r.remaining() > 0 {
		if len(scan.blocks) >= maxCaveats { // each block has >=1 caveat
			return capScan{}, fmt.Errorf("%w: too many blocks", ErrCapInvalid)
		}
		blockLen, ok := r.uvarint()
		if !ok || blockLen == 0 || blockLen > uint64(r.remaining()) {
			return capScan{}, fmt.Errorf("%w: block length", ErrCapInvalid)
		}
		raw, ok := r.bytes(int(blockLen))
		if !ok {
			return capScan{}, fmt.Errorf("%w: truncated block", ErrCapInvalid)
		}
		sig, ok := r.bytes(sigLen)
		if !ok {
			return capScan{}, fmt.Errorf("%w: truncated signature", ErrCapInvalid)
		}
		ref := capBlockRef{raw: raw, sig: sig}
		if mode == capModeEd25519 {
			if len(raw) <= ed25519.PublicKeySize {
				return capScan{}, fmt.Errorf("%w: block too short", ErrCapInvalid)
			}
			ref.nextPub = raw[len(raw)-ed25519.PublicKeySize:]
		}
		scan.blocks = append(scan.blocks, ref)
	}
	if len(scan.blocks) == 0 {
		return capScan{}, fmt.Errorf("%w: no blocks", ErrCapInvalid)
	}
	return scan, nil
}

func (iss *CapIssuer) verifyChainRefs(scan *capScan) error {
	switch iss.mode {
	case capModeHMAC:
		pads := iss.hmacPads
		key := iss.hmacKey
		if scan.keyID != iss.keyID {
			var ok bool
			pads, ok = iss.hmacKeyPads[scan.keyID]
			if !ok {
				return fmt.Errorf("%w: unknown key id", ErrCapSignature)
			}
			key = iss.hmacKeys[scan.keyID]
		}
		expect := hmacRootPads(pads, key, iss.mode, scan.keyID, scan.blocks[0].raw)
		if subtle.ConstantTimeCompare(expect[:], scan.blocks[0].sig) != 1 {
			return ErrCapSignature
		}
		prev := scan.blocks[0].sig
		for _, b := range scan.blocks[1:] {
			expect = hmacAttenuate(prev, b.raw)
			if subtle.ConstantTimeCompare(expect[:], b.sig) != 1 {
				return ErrCapSignature
			}
			prev = b.sig
		}
		return nil
	case capModeEd25519:
		pub := iss.edPub
		if scan.keyID != iss.keyID {
			var ok bool
			pub, ok = iss.edPubs[scan.keyID]
			if !ok {
				return fmt.Errorf("%w: unknown key id", ErrCapSignature)
			}
		}
		var inbuf [1024]byte
		input := appendRootSignInput(inbuf[:0], iss.mode, scan.keyID, scan.blocks[0].raw)
		if !ed25519.Verify(pub, input, scan.blocks[0].sig) {
			return ErrCapSignature
		}
		prevPub := scan.blocks[0].nextPub
		for _, b := range scan.blocks[1:] {
			input = appendAttenuateSignInput(input[:0], b.raw)
			if !ed25519.Verify(ed25519.PublicKey(prevPub), input, b.sig) {
				return ErrCapSignature
			}
			prevPub = b.nextPub
		}
		return nil
	}
	return ErrCapInvalid
}

// foldScanned parses caveats block by block and folds them with
// the narrowing rules, allocating no caveat slices. Semantics and
// errors match parseCapToken+foldBlocks for every token whose
// signature chain verified (the only tokens that reach here).
func foldScanned(scan *capScan, maxCaveats int, now time.Time) (CapClaims, bool, error) {
	if maxCaveats <= 0 {
		maxCaveats = defaultCapMaxCaveats
	}
	var claims CapClaims
	canary := false
	total := 0
	for bi, ref := range scan.blocks {
		body := ref.raw
		if scan.mode == capModeEd25519 {
			body = ref.raw[:len(ref.raw)-ed25519.PublicKeySize]
		}
		r := capReader{b: body}
		count, ok := r.uvarint()
		if !ok || count == 0 || count > 64 {
			return CapClaims{}, false, fmt.Errorf("%w: caveat count", ErrCapInvalid)
		}
		total += int(count)
		if total > maxCaveats {
			return CapClaims{}, false, fmt.Errorf("%w: caveat count exceeds %d", ErrCapInvalid, maxCaveats)
		}
		var seen uint32
		for i := uint64(0); i < count; i++ {
			cav, err := parseCaveat(&r)
			if err != nil {
				return CapClaims{}, false, err
			}
			if seen&(1<<cav.kind) != 0 {
				return CapClaims{}, false, fmt.Errorf("%w: duplicate %s caveat", ErrCapInvalid, cav.kind.name())
			}
			seen |= 1 << cav.kind
			if bi == 0 {
				switch cav.kind {
				case cavID:
					claims.ID = cav.s
				case cavAudience:
					claims.Audience = cav.s
				case cavTenant:
					claims.Tenant = cav.s
				case cavResource:
					claims.Resource = cav.s
				case cavAction:
					claims.Action = cav.s
				case cavExpiresAt:
					claims.ExpiresAt = time.Unix(0, cav.t).UTC()
				case cavNotBefore:
					claims.NotBefore = time.Unix(0, cav.t).UTC()
				case cavMaxUses:
					claims.MaxUses = int(cav.i)
				case cavMaxBytes:
					claims.MaxBytes = cav.i
				case cavMaxAmount:
					claims.MaxAmount = cav.i
				case cavRatePerMin:
					claims.RatePerMin = int(cav.i)
				case cavSourcePin:
					claims.SourcePin = cav.s
				case cavPoPThumb:
					claims.PoPThumb = cav.s
				case cavPurpose:
					claims.Purpose = cav.s
				case cavEpoch:
					claims.Epoch = uint64(cav.i)
				case cavSubject:
					claims.Subject = cav.s
				case cavCanary:
					canary = cav.i != 0
				}
			} else {
				if cav.kind == cavID || cav.kind == cavEpoch || cav.kind == cavCanary {
					return CapClaims{}, false, fmt.Errorf("%w: %s is root-only", ErrCapInvalid, cav.kind.name())
				}
				if err := applyParsedCaveat(&claims, cav, now); err != nil {
					return CapClaims{}, false, err
				}
			}
		}
		if r.remaining() != 0 {
			return CapClaims{}, false, fmt.Errorf("%w: trailing bytes in block", ErrCapInvalid)
		}
		if bi == 0 {
			if claims.ID == "" || claims.ExpiresAt.IsZero() {
				return CapClaims{}, false, fmt.Errorf("%w: root block missing id/exp", ErrCapInvalid)
			}
			if err := validateWireClaims(claims); err != nil {
				return CapClaims{}, false, err
			}
		}
	}
	if !claims.NotBefore.IsZero() && !claims.ExpiresAt.IsZero() && !claims.ExpiresAt.After(claims.NotBefore) {
		return CapClaims{}, false, fmt.Errorf("%w: exp must be after nbf", ErrCapInvalid)
	}
	return claims, canary, nil
}

// validateWireClaims is validateClaims minus the checks the wire
// parser already enforced per caveat (string length/control bytes
// via validCapBytes, numeric bounds in parseCaveat). Pattern and
// source-pin validity are not parser checks and remain here.
func validateWireClaims(c CapClaims) error {
	if !validResourcePatternWire(c.Resource) {
		return fmt.Errorf("%w: resource %q must be exact, prefix/* or *", ErrCapInvalid, c.Resource)
	}
	if !validActionPatternWire(c.Action) {
		return fmt.Errorf("%w: action %q must be exact, prefix:* or *", ErrCapInvalid, c.Action)
	}
	if !c.NotBefore.IsZero() && !c.ExpiresAt.IsZero() && !c.ExpiresAt.After(c.NotBefore) {
		return fmt.Errorf("%w: exp must be after nbf", ErrCapInvalid)
	}
	if c.SourcePin != "" && !validSourcePin(c.SourcePin) {
		return fmt.Errorf("%w: src %q must be an IP or CIDR", ErrCapInvalid, c.SourcePin)
	}
	return nil
}

// applyParsedCaveat is applyCaveat for wire caveats: the parser
// already enforced string length/control bytes and numeric bounds,
// so only narrowing, pattern and source-pin rules run here. The
// rule set is otherwise identical; TestCapFoldScannedMatchesFoldBlocks
// pins the two paths to the same claims.
func applyParsedCaveat(claims *CapClaims, cav parsedCaveat, now time.Time) error {
	var err error
	switch cav.kind {
	case cavAudience:
		claims.Audience, err = narrowStringWire(claims.Audience, cav.s, "aud")
	case cavTenant:
		claims.Tenant, err = narrowStringWire(claims.Tenant, cav.s, "tenant")
	case cavSubject:
		claims.Subject, err = narrowStringWire(claims.Subject, cav.s, "subject")
	case cavPurpose:
		claims.Purpose, err = narrowStringWire(claims.Purpose, cav.s, "purpose")
	case cavSourcePin:
		if !validSourcePin(cav.s) {
			return fmt.Errorf("%w: src %q must be an IP or CIDR", ErrCapInvalid, cav.s)
		}
		claims.SourcePin, err = narrowStringWire(claims.SourcePin, cav.s, "src")
	case cavPoPThumb:
		claims.PoPThumb, err = narrowStringWire(claims.PoPThumb, cav.s, "pop")
	case cavAction:
		if !validActionPatternWire(cav.s) || cav.s == "" {
			return fmt.Errorf("%w: action caveat invalid", ErrCapInvalid)
		}
		if !actionSubset(cav.s, claims.Action) {
			return fmt.Errorf("%w: action %q -> %q", ErrCapWidening, claims.Action, cav.s)
		}
		claims.Action = cav.s
	case cavResource:
		if !validResourcePatternWire(cav.s) || cav.s == "" {
			return fmt.Errorf("%w: resource caveat invalid", ErrCapInvalid)
		}
		if !resourceSubset(cav.s, claims.Resource) {
			return fmt.Errorf("%w: resource %q -> %q", ErrCapWidening, claims.Resource, cav.s)
		}
		claims.Resource = cav.s
	case cavExpiresAt:
		exp := time.Unix(0, cav.t).UTC()
		if !claims.ExpiresAt.IsZero() && exp.After(claims.ExpiresAt) {
			return fmt.Errorf("%w: exp %s -> %s", ErrCapWidening, claims.ExpiresAt, exp)
		}
		claims.ExpiresAt = exp
	case cavNotBefore:
		nbf := time.Unix(0, cav.t).UTC()
		if !claims.NotBefore.IsZero() && nbf.Before(claims.NotBefore) {
			return fmt.Errorf("%w: nbf %s -> %s", ErrCapWidening, claims.NotBefore, nbf)
		}
		claims.NotBefore = nbf
	case cavMaxUses:
		var v int64
		if v, err = narrowLimit(int64(claims.MaxUses), cav.i, "max_uses"); err == nil {
			claims.MaxUses = int(v)
		}
	case cavMaxBytes:
		claims.MaxBytes, err = narrowLimit(claims.MaxBytes, cav.i, "max_bytes")
	case cavMaxAmount:
		claims.MaxAmount, err = narrowLimit(claims.MaxAmount, cav.i, "max_amount")
	case cavRatePerMin:
		var v int64
		if v, err = narrowLimit(int64(claims.RatePerMin), cav.i, "rate"); err == nil {
			claims.RatePerMin = int(v)
		}
	case cavID, cavEpoch, cavCanary:
		return fmt.Errorf("%w: %s is root-only and cannot be caveated", ErrCapWidening, cav.kind.name())
	default:
		return fmt.Errorf("%w: unknown caveat kind %d", ErrCapInvalid, cav.kind)
	}
	return err
}

// narrowStringWire is narrowString without the validCapString
// re-scan (parser-enforced on the wire path).
func narrowStringWire(cur, next, name string) (string, error) {
	if next == "" {
		return "", fmt.Errorf("%w: %s caveat empty or invalid", ErrCapInvalid, name)
	}
	if cur != "" && cur != next {
		return "", fmt.Errorf("%w: %s %q -> %q", ErrCapWidening, name, cur, next)
	}
	return next, nil
}

// foldBlocks derives effective claims: root caveats as minted, then
// each attenuation block folded with the narrowing rules.
func foldBlocks(p *parsedCapToken, now time.Time) (CapClaims, bool, error) {
	var claims CapClaims
	canary := false
	for _, cav := range p.blocks[0].caveats {
		switch cav.kind {
		case cavID:
			claims.ID = cav.s
		case cavAudience:
			claims.Audience = cav.s
		case cavTenant:
			claims.Tenant = cav.s
		case cavResource:
			claims.Resource = cav.s
		case cavAction:
			claims.Action = cav.s
		case cavExpiresAt:
			claims.ExpiresAt = time.Unix(0, cav.t).UTC()
		case cavNotBefore:
			claims.NotBefore = time.Unix(0, cav.t).UTC()
		case cavMaxUses:
			claims.MaxUses = int(cav.i)
		case cavMaxBytes:
			claims.MaxBytes = cav.i
		case cavMaxAmount:
			claims.MaxAmount = cav.i
		case cavRatePerMin:
			claims.RatePerMin = int(cav.i)
		case cavSourcePin:
			claims.SourcePin = cav.s
		case cavPoPThumb:
			claims.PoPThumb = cav.s
		case cavPurpose:
			claims.Purpose = cav.s
		case cavEpoch:
			claims.Epoch = uint64(cav.i)
		case cavSubject:
			claims.Subject = cav.s
		case cavCanary:
			canary = cav.i != 0
		}
	}
	if claims.ID == "" || claims.ExpiresAt.IsZero() {
		return CapClaims{}, false, fmt.Errorf("%w: root block missing id/exp", ErrCapInvalid)
	}
	if err := validateClaims(claims); err != nil {
		return CapClaims{}, false, err
	}
	for _, b := range p.blocks[1:] {
		for _, cav := range b.caveats {
			if err := applyCaveat(&claims, cav.caveat(), now); err != nil {
				return CapClaims{}, false, err
			}
		}
	}
	// No second full validateClaims: root claims were validated
	// above and applyCaveat validates every field it touches
	// (string validity, action/resource pattern, source pin,
	// non-negative limits), so the only invariant an attenuation
	// block can newly break is exp-after-nbf (raise nbf past exp,
	// or lower exp to/below nbf). Check exactly that, with the
	// same error validateClaims would return.
	if !claims.NotBefore.IsZero() && !claims.ExpiresAt.IsZero() && !claims.ExpiresAt.After(claims.NotBefore) {
		return CapClaims{}, false, fmt.Errorf("%w: exp must be after nbf", ErrCapInvalid)
	}
	return claims, canary, nil
}

func rootCaveats(c CapClaims, canary bool) []Caveat {
	cavs := []Caveat{{kind: cavID, s: c.ID}}
	addS := func(k caveatKind, v string) {
		if v != "" {
			cavs = append(cavs, Caveat{kind: k, s: v})
		}
	}
	addI := func(k caveatKind, v int64) {
		if v != 0 {
			cavs = append(cavs, Caveat{kind: k, i: v})
		}
	}
	addS(cavAudience, c.Audience)
	addS(cavTenant, c.Tenant)
	addS(cavResource, c.Resource)
	addS(cavAction, c.Action)
	cavs = append(cavs, Caveat{kind: cavExpiresAt, t: c.ExpiresAt})
	if !c.NotBefore.IsZero() {
		cavs = append(cavs, Caveat{kind: cavNotBefore, t: c.NotBefore})
	}
	addI(cavMaxUses, int64(c.MaxUses))
	addI(cavMaxBytes, c.MaxBytes)
	addI(cavMaxAmount, c.MaxAmount)
	addI(cavRatePerMin, int64(c.RatePerMin))
	addS(cavSourcePin, c.SourcePin)
	addS(cavPoPThumb, c.PoPThumb)
	addS(cavPurpose, c.Purpose)
	cavs = append(cavs, Caveat{kind: cavEpoch, i: int64(c.Epoch)})
	addS(cavSubject, c.Subject)
	if canary {
		cavs = append(cavs, Caveat{kind: cavCanary, i: 1})
	}
	return cavs
}

// ---- encoding ----

func encodeBlock(caveats []Caveat, nextPub []byte) []byte {
	var buf bytes.Buffer
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(caveats)))
	buf.Write(tmp[:n])
	for _, cav := range caveats {
		encodeCaveat(&buf, cav)
	}
	buf.Write(nextPub)
	return buf.Bytes()
}

func encodeCaveat(buf *bytes.Buffer, cav Caveat) {
	var tmp [binary.MaxVarintLen64]byte
	buf.WriteByte(byte(cav.kind))
	switch cav.kind {
	case cavExpiresAt, cavNotBefore:
		n := binary.PutVarint(tmp[:], cav.t.UnixNano())
		buf.Write(tmp[:n])
	case cavMaxUses, cavMaxBytes, cavMaxAmount, cavRatePerMin, cavEpoch:
		n := binary.PutVarint(tmp[:], cav.i)
		buf.Write(tmp[:n])
	case cavCanary:
		if cav.i != 0 {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}
	default: // string kinds
		n := binary.PutUvarint(tmp[:], uint64(len(cav.s)))
		buf.Write(tmp[:n])
		buf.WriteString(cav.s)
	}
}

func encodePayload(keyID string, blocks, sigs [][]byte) []byte {
	var buf bytes.Buffer
	var tmp [binary.MaxVarintLen64]byte
	buf.WriteByte(capWireV1)
	n := binary.PutUvarint(tmp[:], uint64(len(keyID)))
	buf.Write(tmp[:n])
	buf.WriteString(keyID)
	for i, b := range blocks {
		n = binary.PutUvarint(tmp[:], uint64(len(b)))
		buf.Write(tmp[:n])
		buf.Write(b)
		buf.Write(sigs[i])
	}
	return buf.Bytes()
}

// ---- bounded parsing ----

// parsedCaveat is the wire form of Caveat: 32 bytes vs Caveat's 64
// (no time.Time/Duration), halving the caveat-slice bytes Verify
// allocates. t is Unix nanoseconds, exactly as encoded.
type parsedCaveat struct {
	kind caveatKind
	s    string
	i    int64
	t    int64
}

func (pc parsedCaveat) caveat() Caveat {
	cav := Caveat{kind: pc.kind, s: pc.s, i: pc.i}
	if pc.kind == cavExpiresAt || pc.kind == cavNotBefore {
		cav.t = time.Unix(0, pc.t).UTC()
	}
	return cav
}

type parsedBlock struct {
	caveats []parsedCaveat
	raw     []byte
	sig     []byte
	nextPub []byte // Ed25519 only
}

type parsedCapToken struct {
	mode   capMode
	keyID  string
	blocks []parsedBlock
	seed   []byte
}

func totalCaveats(p *parsedCapToken) int {
	n := 0
	for _, b := range p.blocks {
		n += len(b.caveats)
	}
	return n
}

// parseCapToken returns the parsed token by value: the struct itself
// stays on the caller's stack (claims strings alias the payload, not
// the struct). Bounded checks are unchanged and in the same order.
func parseCapToken(token string, maxTokenBytes, maxCaveats int) (parsedCapToken, error) {
	if maxTokenBytes <= 0 {
		maxTokenBytes = defaultCapMaxTokenBytes
	}
	if maxCaveats <= 0 {
		maxCaveats = defaultCapMaxCaveats
	}
	if len(token) == 0 || len(token) > 2*maxTokenBytes+256 {
		return parsedCapToken{}, fmt.Errorf("%w: token size out of bounds", ErrCapInvalid)
	}
	var mode capMode
	var rest string
	switch {
	case strings.HasPrefix(token, capPrefixHMAC):
		mode, rest = capModeHMAC, token[len(capPrefixHMAC):]
	case strings.HasPrefix(token, capPrefixEd):
		mode, rest = capModeEd25519, token[len(capPrefixEd):]
	default:
		return parsedCapToken{}, fmt.Errorf("%w: unknown token prefix", ErrCapInvalid)
	}
	var seed []byte
	if i := strings.IndexByte(rest, '.'); i >= 0 {
		if mode != capModeEd25519 {
			return parsedCapToken{}, fmt.Errorf("%w: unexpected token segment", ErrCapInvalid)
		}
		s, err := base64.RawURLEncoding.DecodeString(rest[i+1:])
		if err != nil || len(s) != ed25519.SeedSize {
			return parsedCapToken{}, fmt.Errorf("%w: malformed delegation segment", ErrCapInvalid)
		}
		seed = s
		rest = rest[:i]
	}
	payload, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return parsedCapToken{}, fmt.Errorf("%w: token encoding", ErrCapInvalid)
	}
	if len(payload) == 0 || len(payload) > maxTokenBytes {
		return parsedCapToken{}, fmt.Errorf("%w: payload size out of bounds", ErrCapInvalid)
	}
	return parseCapPayload(payload, mode, seed, maxCaveats)
}

// capWireString views freshly decoded payload bytes as a string
// without copying. Safe here because the payload is allocated by
// DecodeString inside parseCapToken, is never mutated after decode,
// and is never exposed as a []byte outside the parser — the only
// aliases are immutable strings (keyID, caveat values, hence claims)
// and read-only raw/sig/nextPub slices. The payload stays alive
// exactly as long as the claims derived from it, which is the same
// lifetime the previous per-string copies had.
func capWireString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

func parseCapPayload(payload []byte, mode capMode, seed []byte, maxCaveats int) (parsedCapToken, error) {
	r := &capReader{b: payload}
	version, ok := r.byte_()
	if !ok || version != capWireV1 {
		return parsedCapToken{}, fmt.Errorf("%w: unsupported token version", ErrCapInvalid)
	}
	keyIDLen, ok := r.uvarint()
	if !ok || keyIDLen == 0 || keyIDLen > 64 {
		return parsedCapToken{}, fmt.Errorf("%w: key id length", ErrCapInvalid)
	}
	keyIDBytes, ok := r.bytes(int(keyIDLen))
	if !ok || !validCapBytes(keyIDBytes) {
		return parsedCapToken{}, fmt.Errorf("%w: key id", ErrCapInvalid)
	}
	sigLen := 32
	if mode == capModeEd25519 {
		sigLen = ed25519.SignatureSize
	}
	// Cap 2 covers mint + one attenuation (the Require shape) in one
	// allocation; longer chains grow as before. raw/sig alias the
	// payload (see capWireString) instead of copying per block.
	p := parsedCapToken{mode: mode, keyID: capWireString(keyIDBytes), seed: seed,
		blocks: make([]parsedBlock, 0, 2)}
	total := 0
	for r.remaining() > 0 {
		if len(p.blocks) >= maxCaveats { // each block has >=1 caveat
			return parsedCapToken{}, fmt.Errorf("%w: too many blocks", ErrCapInvalid)
		}
		blockLen, ok := r.uvarint()
		if !ok || blockLen == 0 || blockLen > uint64(r.remaining()) {
			return parsedCapToken{}, fmt.Errorf("%w: block length", ErrCapInvalid)
		}
		raw, ok := r.bytes(int(blockLen))
		if !ok {
			return parsedCapToken{}, fmt.Errorf("%w: truncated block", ErrCapInvalid)
		}
		sig, ok := r.bytes(sigLen)
		if !ok {
			return parsedCapToken{}, fmt.Errorf("%w: truncated signature", ErrCapInvalid)
		}
		block, err := parseBlock(raw, mode, len(p.blocks) == 0)
		if err != nil {
			return parsedCapToken{}, err
		}
		block.raw = raw
		block.sig = sig
		total += len(block.caveats)
		if total > maxCaveats {
			return parsedCapToken{}, fmt.Errorf("%w: caveat count exceeds %d", ErrCapInvalid, maxCaveats)
		}
		p.blocks = append(p.blocks, block)
	}
	if len(p.blocks) == 0 {
		return parsedCapToken{}, fmt.Errorf("%w: no blocks", ErrCapInvalid)
	}
	return p, nil
}

func parseBlock(raw []byte, mode capMode, root bool) (parsedBlock, error) {
	body := raw
	var nextPub []byte
	if mode == capModeEd25519 {
		if len(raw) <= ed25519.PublicKeySize {
			return parsedBlock{}, fmt.Errorf("%w: block too short", ErrCapInvalid)
		}
		nextPub = raw[len(raw)-ed25519.PublicKeySize:]
		body = raw[:len(raw)-ed25519.PublicKeySize]
	}
	r := &capReader{b: body}
	count, ok := r.uvarint()
	if !ok || count == 0 || count > 64 {
		return parsedBlock{}, fmt.Errorf("%w: caveat count", ErrCapInvalid)
	}
	var seen uint32
	caveats := make([]parsedCaveat, count)
	for i := uint64(0); i < count; i++ {
		cav, err := parseCaveat(r)
		if err != nil {
			return parsedBlock{}, err
		}
		if seen&(1<<cav.kind) != 0 {
			return parsedBlock{}, fmt.Errorf("%w: duplicate %s caveat", ErrCapInvalid, cav.kind.name())
		}
		seen |= 1 << cav.kind
		if !root && (cav.kind == cavID || cav.kind == cavEpoch || cav.kind == cavCanary) {
			return parsedBlock{}, fmt.Errorf("%w: %s is root-only", ErrCapInvalid, cav.kind.name())
		}
		caveats[i] = cav
	}
	if r.remaining() != 0 {
		return parsedBlock{}, fmt.Errorf("%w: trailing bytes in block", ErrCapInvalid)
	}
	return parsedBlock{caveats: caveats, nextPub: nextPub}, nil
}

func parseCaveat(r *capReader) (parsedCaveat, error) {
	kb, ok := r.byte_()
	if !ok {
		return parsedCaveat{}, fmt.Errorf("%w: truncated caveat", ErrCapInvalid)
	}
	kind := caveatKind(kb)
	switch kind {
	case cavID, cavAudience, cavTenant, cavResource, cavAction,
		cavSourcePin, cavPoPThumb, cavPurpose, cavSubject:
		n, ok := r.uvarint()
		if !ok || n > defaultCapStringBytes {
			return parsedCaveat{}, fmt.Errorf("%w: %s length", ErrCapInvalid, kind.name())
		}
		b, ok := r.bytes(int(n))
		if !ok || !validCapBytes(b) {
			return parsedCaveat{}, fmt.Errorf("%w: %s value", ErrCapInvalid, kind.name())
		}
		return parsedCaveat{kind: kind, s: capWireString(b)}, nil
	case cavExpiresAt, cavNotBefore:
		v, ok := r.varint()
		if !ok || v <= 0 {
			return parsedCaveat{}, fmt.Errorf("%w: %s value", ErrCapInvalid, kind.name())
		}
		return parsedCaveat{kind: kind, t: v}, nil
	case cavMaxUses, cavRatePerMin:
		v, ok := r.varint()
		if !ok || v < 0 || v > 1_000_000_000 {
			return parsedCaveat{}, fmt.Errorf("%w: %s value", ErrCapInvalid, kind.name())
		}
		return parsedCaveat{kind: kind, i: v}, nil
	case cavMaxBytes, cavMaxAmount, cavEpoch:
		v, ok := r.varint()
		if !ok || v < 0 {
			return parsedCaveat{}, fmt.Errorf("%w: %s value", ErrCapInvalid, kind.name())
		}
		return parsedCaveat{kind: kind, i: v}, nil
	case cavCanary:
		v, ok := r.byte_()
		if !ok || v > 1 {
			return parsedCaveat{}, fmt.Errorf("%w: canary value", ErrCapInvalid)
		}
		return parsedCaveat{kind: kind, i: int64(v)}, nil
	}
	return parsedCaveat{}, fmt.Errorf("%w: unknown caveat kind %d", ErrCapInvalid, kb)
}

type capReader struct {
	b   []byte
	pos int
}

func (r *capReader) remaining() int { return len(r.b) - r.pos }

func (r *capReader) byte_() (byte, bool) {
	if r.remaining() < 1 {
		return 0, false
	}
	v := r.b[r.pos]
	r.pos++
	return v, true
}

func (r *capReader) bytes(n int) ([]byte, bool) {
	if n < 0 || r.remaining() < n {
		return nil, false
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v, true
}

func (r *capReader) uvarint() (uint64, bool) {
	v, n := binary.Uvarint(r.b[r.pos:])
	if n <= 0 {
		return 0, false
	}
	r.pos += n
	return v, true
}

func (r *capReader) varint() (int64, bool) {
	v, n := binary.Varint(r.b[r.pos:])
	if n <= 0 {
		return 0, false
	}
	r.pos += n
	return v, true
}
