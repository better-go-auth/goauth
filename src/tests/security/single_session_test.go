package security

// Phase 6.6: Session.GoAuth.SingleSession revokes a user's other sessions when a new one is created.

import (
	"net/http"
	"testing"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

func TestSingleSession_RevokesOtherSessionsOnLogin(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		name := "disabled (guard)"
		if enabled {
			name = "enabled"
		}
		t.Run(name, func(t *testing.T) {
			helpers.RunForEachSessionStorage(t, helpers.SecurityEnvOptions{
				Admin: true,
				Config: func(c *config.AuthConfig) {
					c.Session.GoAuth.SingleSession = enabled
				},
			}, func(t *testing.T, env *helpers.SecurityEnv) {
				// Step 1: alice signs up (session 1) and signs in from two more browsers
				alice := env.SignUp(t, helpers.UniqueEmail("single-alice"))
				second := alice.SignInNewBrowser(t)
				third := alice.SignInNewBrowser(t)
				bob := env.SignUp(t, helpers.UniqueEmail("single-bob"))

				// Step 2: only the newest alice session is live when SingleSession is on
				wantLive := map[string]bool{"first": !enabled, "second": !enabled, "third": true}
				for label, u := range map[string]*helpers.TestUser{"first": alice, "second": second, "third": third} {
					if got := u.HasSession(t); got != wantLive[label] {
						t.Errorf("alice's %s session live = %v, want %v", label, got, wantLive[label])
					}
				}
				// Step 3: other users are never touched
				if !bob.HasSession(t) {
					t.Error("bob's session was revoked by alice's sign-in")
				}
				// Step 4: the revoked session's token no longer resolves, not only its cookie
				if enabled {
					if sw, _ := env.Auth.Sessions().Get(t.Context(), alice.Token); sw != nil {
						t.Error("the old session token still resolves in the session manager")
					}
				}
			})
		})
	}
}

// TestSingleSession_ImpersonationKeepsTheTargetsSessions: an admin impersonating a user creates a session for
// that user without ending the user's own sessions.
func TestSingleSession_ImpersonationKeepsTheTargetsSessions(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		Admin:  true,
		Config: func(c *config.AuthConfig) { c.Session.GoAuth.SingleSession = true },
	})
	target := env.SignUp(t, helpers.UniqueEmail("single-target"))
	admin := env.CreateAdmin(t, helpers.UniqueEmail("single-admin"))
	if r := admin.Post(t, "/admin/impersonate-user", map[string]any{"userId": target.ID}); r.Status != http.StatusOK {
		t.Fatalf("impersonate-user: %d %s", r.Status, r.Body)
	}
	if !target.HasSession(t) {
		t.Fatal("impersonation revoked the target's own session")
	}
}
