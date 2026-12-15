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
