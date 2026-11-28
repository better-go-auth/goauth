package test

// Phase 6.1 regression test (N18): phone sign-in spends one password hash on every early-reject branch,
// so a response's timing does not reveal whether the number, the credential account or the password exists.

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	phoneconfig "github.com/better-go-auth/goauth/src/plugins/phone-number/config"
)

// TestPhoneSignIn_DummyHashOnEveryRejectBranch counts the hasher calls (Hash and Verify) of one failing
// sign-in per branch; every branch must cost exactly one hashing operation.
func TestPhoneSignIn_DummyHashOnEveryRejectBranch(t *testing.T) {
	var ops atomic.Int64
	hasher := &config.PasswordHasher{
		Hash:   func(p string) (string, error) { ops.Add(1); return "h:" + p, nil },
		Verify: func(h, p string) (bool, error) { ops.Add(1); return h == "h:"+p, nil },
	}
	h := newHarness(t, phoneconfig.PhoneNumberConfig{}, func(c *config.AuthConfig) { c.EmailAndPassword.Password = hasher })

	// Step 1: three users that each fail sign-in at a different early branch
	noAccount := h.phoneUser(t, "p6-noacct@example.com", "password123", "+15550006001", true)
	if err := h.DB.Where("user_id = ? AND provider_id = ?", noAccount, models.ProvCredential).Delete(&models.Account{}).Error; err != nil {
		t.Fatal(err)
	}
	noPassword := h.phoneUser(t, "p6-nopass@example.com", "password123", "+15550006002", true)
	if err := h.DB.Model(&models.Account{}).Where("user_id = ? AND provider_id = ?", noPassword, models.ProvCredential).Update("password", "").Error; err != nil {
		t.Fatal(err)
	}
	h.phoneUser(t, "p6-wrong@example.com", "password123", "+15550006003", true)

	// Step 2: one failing sign-in per branch, each must run the hasher exactly once
	cases := []struct {
		name   string
		phone  string
		status int
		code   string
	}{
		{"unknown number", "+15550006999", http.StatusUnauthorized, "INVALID_PHONE_NUMBER_OR_PASSWORD"},
		{"no credential account", "+15550006001", http.StatusUnauthorized, "INVALID_PHONE_NUMBER_OR_PASSWORD"},
		{"empty stored password", "+15550006002", http.StatusUnauthorized, "UNEXPECTED_ERROR"},
		{"wrong password (reference)", "+15550006003", http.StatusUnauthorized, "INVALID_PHONE_NUMBER_OR_PASSWORD"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops.Store(0)
			r := signIn(h, t, tc.phone, "not-the-password")
			if r.Status != tc.status {
				t.Fatalf("status = %d, want %d (%s)", r.Status, tc.status, r.Body)
			}
			if got := ops.Load(); got != 1 {
				t.Fatalf("hasher operations = %d, want exactly 1 (timing parity with a wrong password)", got)
			}
		})
	}
}
