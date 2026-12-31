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
const (
	pbkdf2Iterations    = 600000
	pbkdf2MinIterations = 1000
	// Cap accepted iterations so a hostile/corrupt stored hash cannot
	// turn one login attempt into unbounded CPU work.
	pbkdf2MaxIterations = 2000000
)

func HashPasswordPBKDF2(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic("vayu: crypto/rand unavailable: " + err.Error())
	}
	h := pbkdf2([]byte(password), salt, pbkdf2Iterations, 32)
	return "pbkdf2$" + strconv.Itoa(pbkdf2Iterations) + "$" +
		base64.RawURLEncoding.EncodeToString(salt) + "$" +
		base64.RawURLEncoding.EncodeToString(h)
}

// CheckPasswordPBKDF2 verifies password against a stored hash. Any
// malformed stored value (wrong shape, empty/short salt or hash,
// non-numeric or absurd iteration count, bad base64) is rejected for
// every password — in particular an empty stored hash must never
// compare equal to a zero-length derived key.
func CheckPasswordPBKDF2(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < pbkdf2MinIterations || iter > pbkdf2MaxIterations {
		return false
	}
	salt, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false
	}
	expect, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(expect) < 16 || len(expect) > 64 {
		return false
	}
	h := pbkdf2([]byte(password), salt, iter, len(expect))
	return subtle.ConstantTimeCompare(h, expect) == 1
}

// PasswordNeedsRehash reports whether stored is not a current-strength
// PBKDF2 hash (legacy format or low iterations) and should be replaced
// after a successful login.
func PasswordNeedsRehash(stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return true
	}
	iter, err := strconv.Atoi(parts[1])
	return err != nil || iter < pbkdf2Iterations
}

func pbkdf2(password, salt []byte, iter, keyLen int) []byte {
	if iter < 1 || keyLen < 1 {
		return nil
	}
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
