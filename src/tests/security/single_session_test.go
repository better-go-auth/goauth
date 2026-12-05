package security

// Phase 6.6: Session.GoAuth.SingleSession revokes a user's other sessions when a new one is created.

import (
	"net/http"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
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

// ─── SingleSession + two-factor ──────────────────────────────────────────────

// singleSessionTwoFactorEnv starts a server with SingleSession and the two-factor plugin (TOTP and OTP).
func singleSessionTwoFactorEnv(t *testing.T) (*helpers.SecurityEnv, *tfOTPBox) {
	t.Helper()
	box := &tfOTPBox{last: map[string]string{}}
	cfg := tfconfig.Config{}
	cfg.OTPOptions.SendOTP = box.send
	return helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		TwoFactor: &cfg,
		Config:    func(c *config.AuthConfig) { c.Session.GoAuth.SingleSession = true },
	}), box
}

// liveTwoFactorSession gives u a live session by completing a 2FA sign-in with a backup code (the first
// verified session of a user, so it has nothing to revoke).
func liveTwoFactorSession(t *testing.T, env *helpers.SecurityEnv, u *helpers.TwoFactorUser) *helpers.TestUser {
	t.Helper()
	b := browserFor(env, u.TestUser)
	challenge(t, b)
	if r := b.Post(t, "/two-factor/verify-backup-code", map[string]any{"code": u.BackupCodes[1]}); r.Status != http.StatusOK {
		t.Fatalf("verify-backup-code: %d %s", r.Status, r.Body)
	}
	if !b.HasSession(t) {
		t.Fatal("the first 2FA session is not live")
	}
	return b
}

// TestSingleSession_TwoFactorPasswordStepKeepsOtherSessions: the password step (provisional session) and a
// wrong second factor must not sign the real user out; only a completed 2FA sign-in revokes the others.
func TestSingleSession_TwoFactorPasswordStepKeepsOtherSessions(t *testing.T) {
	env, _ := singleSessionTwoFactorEnv(t)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("single-tf"))
	victim := liveTwoFactorSession(t, env, u)

	// Step 1: a password-only attacker reaches the challenge; the victim stays signed in
	attacker := browserFor(env, u.TestUser)
	challenge(t, attacker)
	if !victim.HasSession(t) {
		t.Fatal("the password step revoked the user's other session")
	}

	// Step 2: a wrong second factor changes nothing
	if r := attacker.Post(t, "/two-factor/verify-totp", map[string]any{"code": "000000"}); r.Status == http.StatusOK {
		t.Fatalf("a wrong TOTP code was accepted: %s", r.Body)
	}
	if !victim.HasSession(t) {
		t.Fatal("a failed 2FA verification revoked the user's other session")
	}
	if attacker.HasSession(t) {
		t.Fatal("the attacker has a session without the second factor")
	}
}

// TestSingleSession_TwoFactorVerifyRevokesOthers: a completed 2FA sign-in (TOTP, OTP, backup code) is the
// moment the user's other sessions end.
func TestSingleSession_TwoFactorVerifyRevokesOthers(t *testing.T) {
	methods := map[string]func(t *testing.T, b *helpers.TestUser, u *helpers.TwoFactorUser, box *tfOTPBox){
		"totp": func(t *testing.T, b *helpers.TestUser, u *helpers.TwoFactorUser, _ *tfOTPBox) {
			if r := b.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, time.Now().Add(30*time.Second))}); r.Status != http.StatusOK {
				t.Fatalf("verify-totp: %d %s", r.Status, r.Body)
			}
		},
		"otp": func(t *testing.T, b *helpers.TestUser, u *helpers.TwoFactorUser, box *tfOTPBox) {
			if r := b.Post(t, "/two-factor/send-otp", nil); r.Status != http.StatusOK {
				t.Fatalf("send-otp: %d %s", r.Status, r.Body)
			}
			if r := b.Post(t, "/two-factor/verify-otp", map[string]any{"code": box.get(u.Email)}); r.Status != http.StatusOK {
				t.Fatalf("verify-otp: %d %s", r.Status, r.Body)
			}
		},
		"backup code": func(t *testing.T, b *helpers.TestUser, u *helpers.TwoFactorUser, _ *tfOTPBox) {
			if r := b.Post(t, "/two-factor/verify-backup-code", map[string]any{"code": u.BackupCodes[0]}); r.Status != http.StatusOK {
				t.Fatalf("verify-backup-code: %d %s", r.Status, r.Body)
			}
		},
	}
	for name, verify := range methods {
		t.Run(name, func(t *testing.T) {
			env, box := singleSessionTwoFactorEnv(t)
			u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("single-tf-ok"))
			old := liveTwoFactorSession(t, env, u)

			fresh := browserFor(env, u.TestUser)
			challenge(t, fresh)
			verify(t, fresh, u, box)

			if !fresh.HasSession(t) {
				t.Error("the completed 2FA sign-in has no session")
			}
			if old.HasSession(t) {
				t.Error("the completed 2FA sign-in left the user's other session alive")
			}
		})
	}
}

// TestSingleSession_NoTwoFactorUserStillRevokes: a user without 2FA is signed in directly, so the other
// sessions end at once even though the two-factor plugin is installed.
func TestSingleSession_NoTwoFactorUserStillRevokes(t *testing.T) {
	env, _ := singleSessionTwoFactorEnv(t)
	alice := env.SignUp(t, helpers.UniqueEmail("single-plain"))
	second := alice.SignInNewBrowser(t)
	if alice.HasSession(t) {
		t.Error("the first session survived a plain sign-in")
	}
	if !second.HasSession(t) {
		t.Error("the new session is not live")
	}
}
