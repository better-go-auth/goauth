package test

// Phase 1, item 1.1 (finding N1) for generic-oauth, which reuses the social plugin's state code: client
// additionalData on /sign-in/oauth2 must never set a reserved state key (link, errorURL, newUserURL, ...).

import (
	"strings"
	"testing"

	goconfig "github.com/better-go-auth/goauth/src/plugins/generic-oauth/config"
	"github.com/better-go-auth/goauth/src/plugins/social/socialtest"
)

// stateStrategyEnvs returns one env per OAuth state strategy.
func stateStrategyEnvs(t *testing.T, fn func(t *testing.T, e *env)) {
	t.Helper()
	for _, cookie := range []bool{false, true} {
		name := "database"
		if cookie {
			name = "cookie"
		}
		t.Run(name, func(t *testing.T) {
			var opts []envOpts
			if cookie {
				opts = append(opts, envOpts{plugin: func(_ *socialtest.Provider, cfg *goconfig.Config) {
					cfg.StoreStateStrategy = "cookie"
				}})
			}
			fn(t, newEnv(t, opts...))
		})
	}
}

// TestStateInjection_LinkCannotTakeOverAccount: the N1 attack on /sign-in/oauth2. generic-oauth's link branch
// does not even require a verified provider email, so before the fix this attached the attacker's provider
// account to the victim's user.
func TestStateInjection_LinkCannotTakeOverAccount(t *testing.T) {
	stateStrategyEnvs(t, func(t *testing.T, e *env) {
		// Step 1: the victim exists; the provider identity is the attacker's (fake.user@example.com)
		victim := createUser(t, e, "victim@example.com", true)
		// Step 2: sign in with a forged link target
		r := e.flow(t, map[string]any{
			"callbackURL":    "/dashboard",
			"additionalData": map[string]any{"link": map[string]any{"userId": victim.ID, "email": "fake.user@example.com"}},
		})
		// Step 3: an ordinary sign-up of the attacker
		if loc := location(t, r); loc != "/dashboard" || sessionCookie(r) == nil {
			t.Fatalf("location = %q, session cookie = %v; want a sign-in", loc, sessionCookie(r))
		}
		accs := accounts(t, e, "fake")
		if len(accs) != 1 || accs[0].UserID == victim.ID {
			t.Fatalf("accounts = %+v, want one not owned by the victim", accs)
		}
		if owner := userByEmail(t, e, "fake.user@example.com"); owner == nil || owner.ID != accs[0].UserID {
			t.Fatalf("account owner = %+v", owner)
		}
	})
}

// TestStateInjection_ReservedKeys: every reserved key with a hostile value still yields a plain sign-in to the
// server's callback URL.
func TestStateInjection_ReservedKeys(t *testing.T) {
	for key, value := range map[string]any{
		"callbackURL":   "https://evil.example/cb",
		"codeVerifier":  "attacker",
		"errorURL":      "https://evil.example/e",
		"newUserURL":    "https://evil.example/n",
		"link":          map[string]any{"userId": "victim", "email": "fake.user@example.com"},
		"expiresAt":     1,
		"requestSignUp": "yes",
		"oauthState":    "attacker",
	} {
		t.Run(key, func(t *testing.T) {
			stateStrategyEnvs(t, func(t *testing.T, e *env) {
				r := e.flow(t, map[string]any{"callbackURL": "/dashboard", "additionalData": map[string]any{key: value}})
				if loc := location(t, r); loc != "/dashboard" || sessionCookie(r) == nil {
					t.Fatalf("location = %q, session cookie = %v", loc, sessionCookie(r))
				}
			})
		})
	}
}

// TestStateInjection_ErrorURLDoesNotRedirectOffOrigin: a callback error after the state is read goes to the
// default error URL, not additionalData.errorURL.
func TestStateInjection_ErrorURLDoesNotRedirectOffOrigin(t *testing.T) {
	stateStrategyEnvs(t, func(t *testing.T, e *env) {
		// a profile without an email fails after the state was read (error=email_is_missing)
		e.fake.SetUser(socialtest.Profile{Sub: "no-mail", Name: "No Mail"})
		r := e.flow(t, map[string]any{"callbackURL": "/dashboard", "additionalData": map[string]any{"errorURL": "https://evil.example/steal"}})
		expectErrorRedirect(t, r, defaultErrorURL, "email_is_missing")
		if strings.Contains(location(t, r), "evil.example") {
			t.Fatalf("redirected off-origin: %s", location(t, r))
		}
	})
	t.Run("state mismatch error", func(t *testing.T) {
		// a state completed in another browser fails with the state's errorURL (database strategy)
		e := newEnv(t)
		cb := e.authorize(t, e.startFlow(t, map[string]any{"callbackURL": "/dashboard", "additionalData": map[string]any{"errorURL": "https://evil.example/steal"}}))
		freshBrowser(e)
		expectErrorRedirect(t, e.s.Get(t, cb), defaultErrorURL, "state_mismatch")
	})
}

// TestStateInjection_NewUserURLDoesNotRedirectOffOrigin: a new user goes to callbackURL, not
// additionalData.newUserURL; a server-checked newUserCallbackURL still works.
func TestStateInjection_NewUserURLDoesNotRedirectOffOrigin(t *testing.T) {
	stateStrategyEnvs(t, func(t *testing.T, e *env) {
		r := e.flow(t, map[string]any{"callbackURL": "/dashboard", "additionalData": map[string]any{"newUserURL": "https://evil.example/new"}})
		if loc := location(t, r); loc != "/dashboard" {
			t.Fatalf("location = %q, want /dashboard", loc)
		}
	})
	t.Run("legit newUserCallbackURL", func(t *testing.T) {
		e := newEnv(t)
		r := e.flow(t, map[string]any{"callbackURL": "/dashboard", "newUserCallbackURL": "/welcome", "additionalData": map[string]any{"plan": "pro"}})
		if loc := location(t, r); loc != "/welcome" {
			t.Fatalf("location = %q, want /welcome", loc)
		}
	})
}

// TestStateInjection_LinkFlowStillLinksSessionUser: the server link flow (/oauth2/link) keeps working.
func TestStateInjection_LinkFlowStillLinksSessionUser(t *testing.T) {
	stateStrategyEnvs(t, func(t *testing.T, e *env) {
		signUpEmail(t, e, "fake.user@example.com")
		me := userByEmail(t, e, "fake.user@example.com")
		if loc := location(t, e.linkFlow(t, map[string]any{})); loc != "/settings" {
			t.Fatalf("location = %q", loc)
		}
		if accs := accounts(t, e, "fake"); len(accs) != 1 || accs[0].UserID != me.ID {
			t.Fatalf("accounts = %+v", accs)
		}
	})
}
