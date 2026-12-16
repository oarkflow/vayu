//go:build !vayu_lite

package vayu

import (
	"encoding/hex"
	"testing"
)

// RFC 8439 §2.5.2 Poly1305 vector + §2.8.2 AEAD ciphertext.
func TestChaChaVectors(t *testing.T) {
	key, _ := hex.DecodeString("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
	tag := poly1305MAC([]byte("Cryptographic Forum Research Group"), key)
	if hex.EncodeToString(tag[:]) != "a8061dc1305136c6c22b8baf0c0127a9" {
		t.Fatalf("poly1305 tag %x", tag)
	}
	k2, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	ct := chachaPolySeal(k2, nonce, pt, aad)
	if hex.EncodeToString(ct[:16]) != "d31a8d34648e60db7b86afbc53ef7ec2" {
		t.Fatalf("aead ct %x", ct[:16])
	}
	back, err := chachaPolyOpen(k2, nonce, ct, aad)
	if err != nil || string(back) != string(pt) {
		t.Fatalf("aead roundtrip %v", err)
	}
	ct[len(ct)-1] ^= 1
	if _, err := chachaPolyOpen(k2, nonce, ct, aad); err == nil {
		t.Fatal("tampered tag accepted")
	}
}

func TestChaChaQUICKeys(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	keys, err := deriveKeys(secret, 0x1303)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0xc0, 0, 0, 0, 1}
	payload := []byte("hello quic chacha")
	ct, err := keys.SealQUICPacket(42, header, payload)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := keys.OpenQUICPacket(42, header, ct)
	if err != nil || string(pt) != string(payload) {
		t.Fatalf("chacha packet roundtrip: %v %q", err, pt)
	}
	mask, err := keys.QUICHeaderProtectionMask(make([]byte, 16))
	if err != nil || len(mask) != 5 {
		t.Fatalf("chacha hp mask: %v %d", err, len(mask))
	}
	// AES-256 suite derivation (SHA-384 HKDF).
	secret48 := make([]byte, 48)
	keys256, err := deriveKeys(secret48, 0x1302)
	if err != nil {
		t.Fatal(err)
	}
	ct2, _ := keys256.SealQUICPacket(1, header, payload)
	pt2, err := keys256.OpenQUICPacket(1, header, ct2)
	if err != nil || string(pt2) != string(payload) {
		t.Fatalf("aes256 roundtrip: %v", err)
	}
}
