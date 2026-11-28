package test

// Phase 6.1 regression test (N18): username sign-in spends one password hash on every early-reject branch.

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	usernameconfig "github.com/better-go-auth/goauth/src/plugins/username/config"
)

// TestUsernameSignIn_DummyHashOnEveryRejectBranch counts the hasher calls (Hash and Verify) of one failing
// sign-in per branch; every branch must cost exactly one hashing operation.
func TestUsernameSignIn_DummyHashOnEveryRejectBranch(t *testing.T) {
	var ops atomic.Int64
	hasher := &config.PasswordHasher{
		Hash:   func(p string) (string, error) { ops.Add(1); return "h:" + p, nil },
		Verify: func(h, p string) (bool, error) { ops.Add(1); return h == "h:"+p, nil },
	}
	h := newHarness(t, usernameconfig.UsernameConfig{}, func(c *config.AuthConfig) { c.EmailAndPassword.Password = hasher })

	// Step 1: users failing sign-in at different early branches
	noAcct, _ := h.mustSignUp(t, "p6-noacct@example.com", map[string]any{"username": "p6_noacct"})
	if err := h.DB.Where("user_id = ? AND provider_id = ?", noAcct.User.ID, models.ProvCredential).Delete(&models.Account{}).Error; err != nil {
		t.Fatal(err)
	}
	noPass, _ := h.mustSignUp(t, "p6-nopass@example.com", map[string]any{"username": "p6_nopass"})
	if err := h.DB.Model(&models.Account{}).Where("user_id = ? AND provider_id = ?", noPass.User.ID, models.ProvCredential).Update("password", "").Error; err != nil {
		t.Fatal(err)
	}
	h.mustSignUp(t, "p6-wrong@example.com", map[string]any{"username": "p6_wrong"})

	// Step 2: each failing sign-in must run the hasher exactly once
	for _, tc := range []struct{ name, username string }{
		{"unknown username", "p6_nobody"},
		{"no credential account", "p6_noacct"},
		{"empty stored password", "p6_nopass"},
		{"wrong password (reference)", "p6_wrong"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops.Store(0)
			r := h.Post(t, "/api/auth/sign-in/username", map[string]any{"username": tc.username, "password": "not-the-password"})
			expectError(t, r, http.StatusUnauthorized, "INVALID_USERNAME_OR_PASSWORD")
			if got := ops.Load(); got != 1 {
				t.Fatalf("hasher operations = %d, want exactly 1 (timing parity with a wrong password)", got)
			}
		})
	}
}

// TestSignUp_UsernameDerivedFromDisplayUsernameIsValidated: a sign-up with only displayUsername derives the
// username from it, and the derived value passes the same length / format / availability rules as a sent
// username (before the fix it skipped all of them: invalid names were stored, and a taken one hit the unique
// index).
func TestSignUp_UsernameDerivedFromDisplayUsernameIsValidated(t *testing.T) {
	h := newHarness(t, usernameconfig.UsernameConfig{})
	h.mustSignUp(t, "p6-owner@example.com", map[string]any{"username": "p6_taken"})

	cases := []struct {
		name    string
		display string
		code    string // "" = accepted
	}{
		{"too short", "ab", "USERNAME_TOO_SHORT"},
		{"too long", "abcdefghijklmnopqrstuvwxyz0123456789", "USERNAME_TOO_LONG"},
		{"invalid characters", "Bob Smith!", "INVALID_USERNAME"},
		{"taken (case-insensitive)", "P6_Taken", "USERNAME_IS_ALREADY_TAKEN"},
		{"valid", "P6_Fresh.Name", ""},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			email := "p6-derived-" + string(rune('a'+i)) + "@example.com"
			r := h.signUp(t, email, map[string]any{"displayUsername": tc.display})
			if tc.code == "" {
				expectOK(t, r)
				return
			}
			expectError(t, r, http.StatusBadRequest, tc.code)
			// no user was created: the same email can still sign up
			expectOK(t, h.signUp(t, email, map[string]any{"username": "p6_after_" + string(rune('a'+i))}))
		})
	}
}
