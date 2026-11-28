package services

import (
	"github.com/better-go-auth/goauth/src/providers/idgen"
)

// Alphabets of better-auth's generateRandomString.
const (
	alphaLower = "abcdefghijklmnopqrstuvwxyz"
	alphaUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits09   = "0123456789"
	// defaultAlphabet is better-auth's generateRandomString default ("a-z", "0-9", "A-Z", "-_").
	defaultAlphabet = alphaLower + digits09 + alphaUpper + "-_"
)

// RandomString mirrors @better-auth/utils/random: unbiased rejection sampling over charset.
// It delegates to idgen.RandomStringFrom, the shared implementation (same alphabet and length as before).
func RandomString(length int, charset string) string {
	return idgen.RandomStringFrom(length, charset)
}
