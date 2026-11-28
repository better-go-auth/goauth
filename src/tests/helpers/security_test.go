package helpers_test

import (
	"net/http"
	"strings"
	"testing"

	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/better-go-auth/goauth/src/plugins/social/socialtest"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// TestSecurityEnv_StorageModes proves each storage layout is wired as named: a signed-up user has a
// working session, and the DB row / secondary storage exist exactly where the layout says.
func TestSecurityEnv_StorageModes(t *testing.T) {
	helpers.RunForEachSessionStorage(t, helpers.SecurityEnvOptions{}, func(t *testing.T, env *helpers.SecurityEnv) {
		// Step 1: sign up and check the session works
		u := env.SignUp(t, helpers.UniqueEmail("storage"))
		if u.ID == "" || u.Token == "" {
			t.Fatalf("sign-up returned no user id or token")
		}
		if !u.HasSession(t) {
			t.Fatal("expected a session after sign-up")
		}
		// Step 2: check where the session lives
		session := env.Auth.Options().Session
		dbRows := env.DBSessionCount(t, u.ID)
		switch env.Storage {
		case helpers.StorageDBOnly:
			if env.SecondaryStorage != nil || env.Auth.Options().SecondaryStorage != nil || dbRows != 1 {
				t.Fatalf("db-only: storage=%v rows=%d", env.SecondaryStorage, dbRows)
			}
		case helpers.StorageSecondaryOnly:
			if env.SecondaryStorage == nil || session.StoreInDatabase() || dbRows != 0 {
				t.Fatalf("secondary-only: storeInDB=%v rows=%d", session.StoreInDatabase(), dbRows)
			}
		case helpers.StorageBoth:
			if env.SecondaryStorage == nil || !session.StoreInDatabase() || session.PreserveSessionInDatabase || dbRows != 1 {
				t.Fatalf("both: storeInDB=%v preserve=%v rows=%d", session.StoreInDatabase(), session.PreserveSessionInDatabase, dbRows)
			}
		case helpers.StorageBothPreserve:
			if env.SecondaryStorage == nil || !session.StoreInDatabase() || !session.PreserveSessionInDatabase || dbRows != 1 {
				t.Fatalf("both+preserve: storeInDB=%v preserve=%v rows=%d", session.StoreInDatabase(), session.PreserveSessionInDatabase, dbRows)
			}
		}
		// Step 3: sign-out ends the browser's session
		u.SignOut(t)
		if u.HasSession(t) {
			t.Fatal("expected no session after sign-out")
		}
	})
}

// TestSecurityEnv_TwoFactorUser proves CreateTwoFactorUser leaves a user whose sign-in is challenged and
// whose known TOTP secret completes the challenge.
func TestSecurityEnv_TwoFactorUser(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{TwoFactor: &tfconfig.Config{}})
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf"))
	if u.Secret == "" || len(u.BackupCodes) == 0 {
		t.Fatalf("missing secret or backup codes")
	}
	// Step 1: sign-in returns the challenge, not a session
	r := u.SignIn(t)
	if r.Status != http.StatusOK || !strings.Contains(string(r.Body), `"twoFactorRedirect":true`) {
		t.Fatalf("expected two-factor challenge, got %d %s", r.Status, r.Body)
	}
	if u.HasSession(t) {
		t.Fatal("no session expected before the second factor")
	}
	// Step 2: the TOTP code completes sign-in
	if r := u.Post(t, "/two-factor/verify-totp", map[string]any{"code": u.TOTP()}); r.Status != http.StatusOK {
		t.Fatalf("verify-totp: %d %s", r.Status, r.Body)
	}
	if !u.HasSession(t) {
		t.Fatal("expected a session after verify-totp")
	}
}

// TestSecurityEnv_OrgWithRoles proves CreateOrgWithRoles yields owner, admin and member rows.
func TestSecurityEnv_OrgWithRoles(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &orgconfig.OrgConfig{}})
	f := env.CreateOrgWithRoles(t, "acme")
	want := map[string]string{f.Owner.ID: "owner", f.Admin.ID: "admin", f.Member.ID: "member"}
	for userID, role := range want {
		m, err := env.OrgPlugin.Service().GetMember(t.Context(), f.ID, userID)
		if err != nil {
			t.Fatalf("GetMember: %v", err)
		}
		if string(m.Role) != role || f.MemberIDs[userID] != m.ID {
			t.Fatalf("user %s: role %q (want %q), member id %q (fixture %q)", userID, m.Role, role, m.ID, f.MemberIDs[userID])
		}
	}
}

// TestSecurityEnv_FakeOAuth proves the wrapped fake provider completes a social sign-in.
func TestSecurityEnv_FakeOAuth(t *testing.T) {
	fake := helpers.NewFakeOAuth(t)
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{OAuth: fake})
	fake.SetUser(socialtest.Profile{Sub: "sub-smoke", Email: "smoke@example.com", EmailVerified: true, Name: "Smoke"})
	u := env.NewBrowser()
	r := env.SocialSignIn(t, u, map[string]any{"callbackURL": "http://localhost:3000/dashboard"})
	if r.Status != http.StatusFound {
		t.Fatalf("callback: %d %s", r.Status, r.Body)
	}
	if !u.HasSession(t) {
		t.Fatal("expected a session after the OAuth callback")
	}
}
