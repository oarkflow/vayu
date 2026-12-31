package vayu

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Independent minimal verifier: naive recursive MTH straight from
// RFC 6962, sharing no code with the ledger implementation.
func naiveLeafHash(leaf []byte) []byte {
	h := sha256.Sum256(append([]byte{0}, leaf...))
	return h[:]
}
func naiveMTH(leaves [][]byte) []byte {
	n := len(leaves)
	if n == 0 {
		h := sha256.Sum256(nil)
		return h[:]
	}
	if n == 1 {
		return naiveLeafHash(leaves[0])
	}
	k := 1
	for k*2 < n {
		k *= 2
	}
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(naiveMTH(leaves[:k]))
	h.Write(naiveMTH(leaves[k:]))
	return h.Sum(nil)
}

// naiveInclusionRoot recomputes a root from leaf+proof by walking the
// tree shape recursively (different formulation from the iterative
// verifier in ledger.go).
func naiveInclusionRoot(leaf []byte, index, size int, proof [][]byte) []byte {
	if size == 1 {
		return naiveLeafHash(leaf)
	}
	k := 1
	for k*2 < size {
		k *= 2
	}
	sibling := proof[len(proof)-1]
	rest := proof[:len(proof)-1]
	var left, right []byte
	if index < k {
		left = naiveInclusionRoot(leaf, index, k, rest)
		right = sibling
	} else {
		left = sibling
		right = naiveInclusionRoot(leaf, index-k, size-k, rest)
	}
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

func testLedger(t *testing.T, n int) (*TransparencyLedger, [][]byte, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewTransparencyLedger(LedgerConfig{Signer: key})
	if err != nil {
		t.Fatal(err)
	}
	var leaves [][]byte
	for i := 0; i < n; i++ {
		ev := SecurityEvent{Kind: "test.event", Actor: "w8", Subject: string(rune('a' + i%26)), Detail: map[string]string{"i": string(rune('0' + i%10))}}
		idx, err := l.Append(ev)
		if err != nil || idx != uint64(i) {
			t.Fatalf("append %d: idx=%d err=%v", i, idx, err)
		}
		leaf, _ := l.Leaf(idx)
		leaves = append(leaves, leaf)
		if want := naiveMTH(leaves); !bytes.Equal(l.Root(), want) {
			t.Fatalf("root after %d leaves mismatch vs naive MTH", i+1)
		}
	}
	return l, leaves, key
}

func TestLedgerInclusionAndConsistencyProofs(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 8, 13, 16, 17} {
		l, leaves, _ := testLedger(t, n)
		root := l.Root()
		for i := 0; i < n; i++ {
			proof, err := l.InclusionProof(uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			if got := naiveInclusionRoot(leaves[i], i, n, proof); !bytes.Equal(got, root) {
				t.Fatalf("n=%d i=%d naive inclusion root mismatch", n, i)
			}
			if !VerifyInclusionProof(naiveLeafHash(leaves[i]), uint64(i), uint64(n), proof, root) {
				t.Fatalf("n=%d i=%d VerifyInclusionProof failed", n, i)
			}
			// Tampered proof must fail.
			if len(proof) > 0 {
				bad := append([][]byte{}, proof...)
				bad[0] = append([]byte{}, bad[0]...)
				bad[0][0] ^= 1
				if VerifyInclusionProof(naiveLeafHash(leaves[i]), uint64(i), uint64(n), bad, root) {
					t.Fatalf("n=%d i=%d tampered proof verified", n, i)
				}
			}
		}
		for first := 0; first <= n; first++ {
			proof, err := l.ConsistencyProof(uint64(first), uint64(n))
			if err != nil {
				t.Fatal(err)
			}
			firstRoot := naiveMTH(leaves[:first])
			if !VerifyConsistencyProof(uint64(first), uint64(n), proof, firstRoot, root) {
				t.Fatalf("n=%d first=%d consistency proof failed", n, first)
			}
			if first > 0 && first < n {
				wrong := naiveMTH([][]byte{[]byte("other")})
				if VerifyConsistencyProof(uint64(first), uint64(n), proof, wrong, root) {
					t.Fatalf("n=%d first=%d consistency verified against wrong root", n, first)
				}
			}
		}
	}
}

func TestLedgerSignedTreeHeadAndWitnessFork(t *testing.T) {
	_, wkey, _ := ed25519.GenerateKey(rand.Reader)
	witness := NewLocalWitness("witness-1", wkey)
	l, _, key := testLedger(t, 4)
	l.cfg.Witnesses = []LedgerWitness{witness}

	sth, err := l.TreeHead()
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTreeHead(key.Public().(ed25519.PublicKey), sth) {
		t.Fatal("STH signature does not verify")
	}
	sth, err = l.CosignTreeHead(sth)
	if err != nil {
		t.Fatal(err)
	}
	if len(sth.Witnesses) != 1 || !VerifyWitnessSignature(witness.PublicKey(), sth, sth.Witnesses[0]) {
		t.Fatal("witness cosignature missing/invalid")
	}

	// Grow the honest log; witness cosigns with consistency proof.
	for i := 0; i < 3; i++ {
		if _, err := l.Append(SecurityEvent{Kind: "test.more"}); err != nil {
			t.Fatal(err)
		}
	}
	sth2, _ := l.TreeHead()
	if _, err := l.CosignTreeHead(sth2); err != nil {
		t.Fatalf("honest growth refused: %v", err)
	}

	// Fork: a second ledger with same signer but different history.
	fork, err := NewTransparencyLedger(LedgerConfig{Signer: key, Witnesses: []LedgerWitness{witness}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		_, _ = fork.Append(SecurityEvent{Kind: "fork.event", Subject: "evil"})
	}
	forkSTH, _ := fork.TreeHead()
	if forkSTH.TreeSize != sth2.TreeSize || bytes.Equal(forkSTH.RootHash, sth2.RootHash) {
		t.Fatal("fork setup wrong")
	}
	if _, err := fork.CosignTreeHead(forkSTH); !errors.Is(err, ErrLedgerFork) {
		t.Fatalf("witness cosigned fork, err=%v", err)
	}
	if err := CheckTreeHeadFork(sth2, forkSTH, nil); !errors.Is(err, ErrLedgerFork) {
		t.Fatalf("CheckTreeHeadFork missed same-size fork: %v", err)
	}
	// Inconsistent larger head with bogus proof is also a fork.
	bigger, _ := NewTransparencyLedger(LedgerConfig{Signer: key})
	for i := 0; i < 9; i++ {
		_, _ = bigger.Append(SecurityEvent{Kind: "fork.event"})
	}
	bigSTH, _ := bigger.TreeHead()
	proof, _ := l.ConsistencyProof(sth2.TreeSize, 9) // l only has 7; expect error
	if proof != nil {
		t.Fatal("proof beyond size should fail")
	}
	if err := CheckTreeHeadFork(sth2, bigSTH, [][]byte{make([]byte, 32)}); !errors.Is(err, ErrLedgerFork) {
		t.Fatalf("CheckTreeHeadFork accepted bogus proof: %v", err)
	}
}

func TestLedgerPersistenceReloadAndTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.log")
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	l, err := NewTransparencyLedger(LedgerConfig{Signer: key}, WithLedgerPath(path, true))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.AppendSecurityEvent(SecurityEvent{Kind: "cap.mint", Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.PublishTrustRoot(TrustRootJWKS, "main", []byte(`{"keys":[]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.PublishTrustRoot(TrustRootOHTTP, "gw1", []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	root, size := l.Root(), l.Size()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	l2, err := NewTransparencyLedger(LedgerConfig{Signer: key, Path: path, FSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if l2.Size() != size || !bytes.Equal(l2.Root(), root) {
		t.Fatal("reloaded ledger differs")
	}
	val, idx, ok := l2.LookupTrustRoot(TrustRootJWKS, "main")
	if !ok || string(val) != `{"keys":[]}` || idx != 1 {
		t.Fatalf("trust root lookup after reload: %q %d %v", val, idx, ok)
	}
	if _, _, ok := l2.LookupTrustRoot(TrustRootECH, "main"); ok {
		t.Fatal("phantom trust root")
	}
	// Latest publication wins.
	if _, err := l2.PublishTrustRoot(TrustRootJWKS, "main", []byte(`{"keys":[1]}`)); err != nil {
		t.Fatal(err)
	}
	val, _, _ = l2.LookupTrustRoot(TrustRootJWKS, "main")
	if string(val) != `{"keys":[1]}` {
		t.Fatalf("latest trust root not returned: %s", val)
	}
	_ = l2.Close()

	// Tamper with a leaf in the file: reopen must fail verification.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte("Y2FwLm1pbnQ="), []byte("Y2FwLmRlbnk="), 1) // cap.mint -> cap.deny-ish b64 fragment may not exist
	if bytes.Equal(tampered, data) {
		// Fall back: flip a byte inside the first leaf field.
		tampered = append([]byte{}, data...)
		i := bytes.Index(tampered, []byte(`"leaf":"`))
		tampered[i+10] ^= 1
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTransparencyLedger(LedgerConfig{Path: path}); err == nil {
		t.Fatal("tampered ledger file opened without error")
	}
}
