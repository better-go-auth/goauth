package idgen

import (
	"regexp"
	"strings"
	"testing"
)

func TestRandomIDs(t *testing.T) {
	re := regexp.MustCompile(`^[a-zA-Z0-9]{32}$`)
	seen := map[string]bool{}
	for range 100 {
		id := GenerateID()
		if !re.MatchString(id) || seen[id] {
			t.Fatalf("bad or duplicate id %q", id)
		}
		seen[id] = true
	}
	if len(ULID()) != 26 {
		t.Fatal("ULID must be 26 chars")
	}
}

// TestRandomStringFrom checks the shared generator keeps each caller's length and alphabet and uses every
// symbol (a rough uniformity check that catches a broken rejection bound).
func TestRandomStringFrom(t *testing.T) {
	alphabets := []string{
		"0123456789",                           // two-factor OTP digits
		"abcdefghijklmnopqrstuvwxyz0123456789", // passkey lowerDigits
		"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",   // two-factor backup codes
		"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_", // better-auth default (social, OTT)
		idAlphabet,
	}
	for _, alpha := range alphabets {
		for _, n := range []int{0, 1, 6, 32, 128} {
			s := RandomStringFrom(n, alpha)
			if len(s) != n {
				t.Fatalf("len = %d, want %d", len(s), n)
			}
			for i := 0; i < len(s); i++ {
				if !strings.ContainsRune(alpha, rune(s[i])) {
					t.Fatalf("char %q not in alphabet %q", s[i], alpha)
				}
			}
		}
		seen := map[byte]bool{}
		for _, c := range []byte(RandomStringFrom(20000, alpha)) {
			seen[c] = true
		}
		if len(seen) != len(alpha) {
			t.Fatalf("alphabet %q: saw %d of %d symbols", alpha, len(seen), len(alpha))
		}
	}
	if RandomStringFrom(-1, "ab") != "" {
		t.Fatal("negative length must give an empty string")
	}
	if len(RandomString(32)) != 32 || !IsToken(RandomString(32)) {
		t.Fatal("RandomString must keep the 32-char [a-zA-Z0-9] shape")
	}
}

// TestRandomStringFrom_BadAlphabetPanics checks an empty alphabet is rejected loudly.
func TestRandomStringFrom_BadAlphabetPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for empty alphabet")
		}
	}()
	RandomStringFrom(4, "")
}
