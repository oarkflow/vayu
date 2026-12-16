package vayu

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"
)

// PBKDF2-HMAC-SHA256 password hashing (zero-dep, OWASP params).
// Format: pbkdf2$iterations$salt$hash
func HashPasswordPBKDF2(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	const iter = 600000
	h := pbkdf2([]byte(password), salt, iter, 32)
	return "pbkdf2$" + strconv.Itoa(iter) + "$" +
		base64.RawURLEncoding.EncodeToString(salt) + "$" +
		base64.RawURLEncoding.EncodeToString(h)
}
func CheckPasswordPBKDF2(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iter, _ := strconv.Atoi(parts[1])
	salt, _ := base64.RawURLEncoding.DecodeString(parts[2])
	expect, _ := base64.RawURLEncoding.DecodeString(parts[3])
	h := pbkdf2([]byte(password), salt, iter, len(expect))
	return subtle.ConstantTimeCompare(h, expect) == 1
}
func pbkdf2(password, salt []byte, iter, keyLen int) []byte {
	var dk []byte
	for block := 1; len(dk) < keyLen; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := append([]byte{}, u...)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
