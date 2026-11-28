package test

// Phase 6.2 regression tests (A HIGH-09): the challenge is tagged with its ceremony, a credential ID can be
// registered once (pre-check plus unique index), and AuthenticatorSelection.UserVerification="required" is
// enforced at verification time.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/better-go-auth/goauth/src/config"
	pkconfig "github.com/better-go-auth/goauth/src/plugins/passkey/config"
	pkmodels "github.com/better-go-auth/goauth/src/plugins/passkey/models"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// countPasskeys returns how many passkey rows exist in total (orphans included).
func countPasskeys(t *testing.T, s *compattest.Server) int64 {
	t.Helper()
	var n int64
	if err := s.DB.Model(&pkmodels.Passkey{}).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPasskey_CrossCeremonyChallengeRejected: a challenge issued by one ceremony is refused by the other,
// and in particular an anonymous authentication challenge cannot create a registration (an orphan passkey
// with an empty user ID, bypassing resolveUser) when RequireSession is false.
func TestPasskey_CrossCeremonyChallengeRejected(t *testing.T) {
	resolvedID := "" // the user resolveUser hands back (an existing account, created below)
	s, _ := newServer(t, pkconfig.PasskeyConfig{Registration: pkconfig.RegistrationConfig{
		RequireSession: pkconfig.Bool(false),
		ResolveUser: func(ctx context.Context, in pkconfig.ResolveUserInput) (*pkconfig.RegistrationUser, error) {
			return &pkconfig.RegistrationUser{ID: resolvedID, Name: "resolved@example.com"}, nil
		},
	}})
	resolvedID = signUp(t, withJar(s), "resolved@example.com")

	t.Run("authentication challenge cannot register", func(t *testing.T) {
		a := newSoftAuthenticator(t, "localhost", appOrigin)
		// Step 1: the anonymous authentication options (UserData.ID is empty)
		ch := challengeOf(t, s.Get(t, base+"/passkey/generate-authenticate-options"))
		// Step 2: redeem that challenge as a registration
		r := s.Post(t, base+"/passkey/verify-registration", map[string]any{"response": a.register(t, ch)})
		expectErr(t, r, http.StatusBadRequest, "CHALLENGE_NOT_FOUND")
		if n := countPasskeys(t, s); n != 0 {
			t.Fatalf("an orphan passkey was stored: %d rows", n)
		}
	})

	t.Run("registration challenge cannot authenticate", func(t *testing.T) {
		a := newSoftAuthenticator(t, "localhost", appOrigin)
		// Step 1: a real registration (so the credential exists) ...
		ch := challengeOf(t, s.Get(t, base+"/passkey/generate-register-options"))
		if r := s.Post(t, base+"/passkey/verify-registration", map[string]any{"response": a.register(t, ch)}); r.Status != http.StatusOK {
			t.Fatalf("register: %d %s", r.Status, r.Body)
		}
		// Step 2: ... then a fresh registration challenge presented to verify-authentication
		ch = challengeOf(t, s.Get(t, base+"/passkey/generate-register-options"))
		r := s.Post(t, base+"/passkey/verify-authentication", map[string]any{"response": a.assert(t, ch)})
		expectErr(t, r, http.StatusBadRequest, "CHALLENGE_NOT_FOUND")
	})

	t.Run("matching ceremonies still work", func(t *testing.T) {
		a := newSoftAuthenticator(t, "localhost", appOrigin)
		ch := challengeOf(t, s.Get(t, base+"/passkey/generate-register-options"))
		if r := s.Post(t, base+"/passkey/verify-registration", map[string]any{"response": a.register(t, ch)}); r.Status != http.StatusOK {
			t.Fatalf("register: %d %s", r.Status, r.Body)
		}
		if r := signInPasskey(t, s, a); r.Status != http.StatusOK {
			t.Fatalf("sign-in: %d %s", r.Status, r.Body)
		}
	})
}

// TestPasskey_DuplicateCredentialIDRejected: the same credential cannot be registered twice, neither by the
// same user nor by another one, and the first owner's passkey is untouched.
func TestPasskey_DuplicateCredentialIDRejected(t *testing.T) {
	s, _ := newServer(t, pkconfig.PasskeyConfig{})
	aliceID := signUp(t, s, "dup-alice@example.com")
	a := newSoftAuthenticator(t, "localhost", appOrigin)
	registerPasskey(t, s, a, "alice laptop")

	register := func(browser *compattest.Server, auth *softAuthenticator) *compattest.Response {
		ch := challengeOf(t, browser.Get(t, base+"/passkey/generate-register-options"))
		return browser.Post(t, base+"/passkey/verify-registration", map[string]any{"response": auth.register(t, ch)})
	}
	t.Run("same user", func(t *testing.T) {
		expectErr(t, register(s, a), http.StatusBadRequest, "PREVIOUSLY_REGISTERED")
	})
	t.Run("another user", func(t *testing.T) {
		bob := withJar(s)
		bobID := signUp(t, bob, "dup-bob@example.com")
		expectErr(t, register(bob, a), http.StatusBadRequest, "PREVIOUSLY_REGISTERED")
		if rows := dbPasskeys(t, s, bobID); len(rows) != 0 {
			t.Fatalf("bob got %d rows for alice's credential", len(rows))
		}
	})
	if rows := dbPasskeys(t, s, aliceID); len(rows) != 1 {
		t.Fatalf("alice's rows = %d, want 1", len(rows))
	}
	// alice's passkey still signs in
	if r := signInPasskey(t, withJar(s), a); r.Status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", r.Status, r.Body)
	}
}

// TestPasskey_CredentialIDUniqueIndex: the database itself refuses a duplicate credential ID, and the
// migration skips (does not fail on) an existing database that already holds duplicates, creating the index
// once they are gone.
func TestPasskey_CredentialIDUniqueIndex(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:pk_idx_phase6?mode=memory&cache=private"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	mig := pkmodels.NewMigrator(db)
	ctx := context.Background()
	if err := mig.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	row := func(id, cred string) *pkmodels.Passkey {
		return &pkmodels.Passkey{ID: id, PublicKey: "k", UserID: "u", CredentialID: cred, DeviceType: "singleDevice"}
	}

	// Step 1: a fresh table has the unique index
	if !db.Migrator().HasIndex(&pkmodels.Passkey{}, pkmodels.CredentialIDUniqueIndex) {
		t.Fatal("unique credential_id index missing after migration")
	}
	if err := db.Create(row("1", "same")).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(row("2", "same")).Error; err == nil {
		t.Fatal("the database accepted a duplicate credential ID")
	}

	// Step 2: a legacy table (no unique index) with duplicates fails with a clear error naming the index, and
	// the index is not created
	if err := db.Migrator().DropIndex(&pkmodels.Passkey{}, pkmodels.CredentialIDUniqueIndex); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(row("2", "same")).Error; err != nil {
		t.Fatal(err)
	}
	if err := mig.Migrate(ctx); err == nil || !strings.Contains(err.Error(), pkmodels.CredentialIDUniqueIndex) || !strings.Contains(err.Error(), "1 duplicated") {
		t.Fatalf("migration must fail naming the index while duplicates exist, got: %v", err)
	}
	if db.Migrator().HasIndex(&pkmodels.Passkey{}, pkmodels.CredentialIDUniqueIndex) {
		t.Fatal("index must not be created while duplicates exist")
	}

	// Step 3: after cleaning up the duplicates the next migration creates it
	if err := db.Delete(&pkmodels.Passkey{}, "id = ?", "2").Error; err != nil {
		t.Fatal(err)
	}
	if err := mig.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if !db.Migrator().HasIndex(&pkmodels.Passkey{}, pkmodels.CredentialIDUniqueIndex) {
		t.Fatal("index must be created once the duplicates are gone")
	}
}

// TestPasskey_UserVerificationRequired: with AuthenticatorSelection.UserVerification="required" an
// authenticator that does not report the UV flag is refused at registration and at authentication, the
// authentication options ask for it, and "preferred" (the default) still accepts such an authenticator.
func TestPasskey_UserVerificationRequired(t *testing.T) {
	cases := []struct {
		name       string
		uv         string // configured userVerification ("" = default)
		authFlags  byte   // flags of the authenticator
		wantRegOK  bool
		wantAuthOK bool
		wantOption string
	}{
		{"required, UV reported", "required", flagUP | flagUV, true, true, "required"},
		{"required, UV missing", "required", flagUP, false, false, "required"},
		{"preferred, UV missing", "preferred", flagUP, true, true, "preferred"},
		{"default, UV missing", "", flagUP, true, true, "preferred"},
		{"discouraged, UV missing", "discouraged", flagUP, true, true, "discouraged"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pkconfig.PasskeyConfig{}
			if tc.uv != "" {
				cfg.AuthenticatorSelection = &pkconfig.AuthenticatorSelection{UserVerification: tc.uv}
			}
			s, _ := newServer(t, cfg, func(c *config.AuthConfig) {})
			signUp(t, s, "uv@example.com")
			a := newSoftAuthenticator(t, "localhost", appOrigin)
			a.flags = tc.authFlags

			// registration
			ch := challengeOf(t, s.Get(t, base+"/passkey/generate-register-options"))
			r := s.Post(t, base+"/passkey/verify-registration", map[string]any{"response": a.register(t, ch)})
			if tc.wantRegOK {
				if r.Status != http.StatusOK {
					t.Fatalf("registration: %d %s", r.Status, r.Body)
				}
			} else {
				expectErr(t, r, http.StatusInternalServerError, "FAILED_TO_VERIFY_REGISTRATION")
			}

			// a registered credential is needed to reach the verification step: register one with UV when
			// the first registration was refused
			auth := a
			if !tc.wantRegOK {
				auth = newSoftAuthenticator(t, "localhost", appOrigin)
				auth.flags = flagUP | flagUV
				c2 := challengeOf(t, s.Get(t, base+"/passkey/generate-register-options"))
				if r := s.Post(t, base+"/passkey/verify-registration", map[string]any{"response": auth.register(t, c2)}); r.Status != http.StatusOK {
					t.Fatalf("setup registration: %d %s", r.Status, r.Body)
				}
				auth.flags = tc.authFlags // now assert without UV
			}
			// authentication: options ask for the configured user verification
			var opts struct {
				Challenge        string `json:"challenge"`
				UserVerification string `json:"userVerification"`
			}
			s.Get(t, base+"/passkey/generate-authenticate-options").JSON(t, &opts)
			if opts.UserVerification != tc.wantOption {
				t.Fatalf("authentication options userVerification = %q, want %q", opts.UserVerification, tc.wantOption)
			}
			ra := s.Post(t, base+"/passkey/verify-authentication", map[string]any{"response": auth.assert(t, opts.Challenge)})
			if tc.wantAuthOK {
				if ra.Status != http.StatusOK {
					t.Fatalf("authentication: %d %s", ra.Status, ra.Body)
				}
			} else {
				expectErr(t, ra, http.StatusBadRequest, "AUTHENTICATION_FAILED")
			}
		})
	}
}
