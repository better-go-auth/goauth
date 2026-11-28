// Package security holds end-to-end regression tests of the security fix plan
// (_docs/bugs/2026-11-28-fix-and-implementation-plan.md), built on src/tests/helpers.
package security

// Phase 1, item 1.1 (finding N1): client additionalData must never set a reserved OAuth state key, and the
// redirect targets stored in the state are re-checked against the trusted origins at callback time.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/better-go-auth/goauth/src/models"
	socialconfig "github.com/better-go-auth/goauth/src/plugins/social/config"
	"github.com/better-go-auth/goauth/src/plugins/social/socialtest"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

const evil = "https://evil.example"

// stateStrategies runs fn once per OAuth state strategy (database row + signed cookie, encrypted cookie).
func stateStrategies(t *testing.T, fn func(t *testing.T, env *helpers.SecurityEnv)) {
	t.Helper()
	for _, strategy := range []socialconfig.StateStrategy{socialconfig.StateDatabase, socialconfig.StateCookie} {
		t.Run(string(strategy), func(t *testing.T) {
			fake := helpers.NewFakeOAuth(t)
			env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
				OAuth:  fake,
				Social: func(c *socialconfig.SocialConfig) { c.StoreStateStrategy = strategy },
			})
			fn(t, env)
		})
	}
}

// fakeAccounts returns every account row of the fake provider.
func fakeAccounts(t *testing.T, env *helpers.SecurityEnv) []models.Account {
	t.Helper()
	var out []models.Account
	if err := env.DB.Where("provider_id = ?", helpers.FakeOAuthProviderID).Find(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

// userAccounts returns every account row of userID.
func userAccounts(t *testing.T, env *helpers.SecurityEnv, userID string) []models.Account {
	t.Helper()
	var out []models.Account
	if err := env.DB.Where("user_id = ?", userID).Order("id").Find(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

// redirectLocation asserts a 302 and returns its Location.
func redirectLocation(t *testing.T, r *compattest.Response) string {
	t.Helper()
	if r.Status != http.StatusFound {
		t.Fatalf("expected 302, got %d: %s", r.Status, r.Body)
	}
	return r.Header.Get("Location")
}

// assertNotEvil fails when loc points at the attacker's origin.
func assertNotEvil(t *testing.T, loc string) {
	t.Helper()
	if strings.Contains(loc, "evil.example") {
		t.Fatalf("redirected off-origin: %s", loc)
	}
}

// TestOAuthState_AdditionalDataLinkCannotTakeOverAccount is the N1 account takeover: the attacker signs in
// with their own provider identity and additionalData.link naming the victim. Before the fix the callback took
// the link branch and attached the attacker's provider account to the victim's user (so the attacker could
// later sign in as the victim). Now it is an ordinary sign-in of the attacker.
func TestOAuthState_AdditionalDataLinkCannotTakeOverAccount(t *testing.T) {
	stateStrategies(t, func(t *testing.T, env *helpers.SecurityEnv) {
		// Step 1: the victim has an email/password account
		victim := env.SignUp(t, helpers.UniqueEmail("victim"))
		before := userAccounts(t, env, victim.ID)

		// Step 2: the attacker's own (verified) provider identity
		attackerEmail := helpers.UniqueEmail("attacker")
		env.OAuth.SetUser(socialtest.Profile{Sub: "attacker-sub", Email: attackerEmail, EmailVerified: true, Name: "Attacker"})

		// Step 3: sign in with a forged link target
		attacker := env.NewBrowser()
		r := env.SocialSignIn(t, attacker, map[string]any{
			"callbackURL":    "/dashboard",
			"additionalData": map[string]any{"link": map[string]any{"userId": victim.ID, "email": attackerEmail}},
		})

		// Step 4: an ordinary sign-up of the attacker: session cookie, back to the callback URL
		if loc := redirectLocation(t, r); loc != "/dashboard" {
			t.Fatalf("location = %q, want /dashboard", loc)
		}
		if r.Cookie("better-auth.session_token") == nil {
			t.Fatal("expected a session cookie (sign-in flow), got none (link flow?)")
		}

		// Step 5: nothing was linked to the victim, and the provider account belongs to a new user
		if after := userAccounts(t, env, victim.ID); len(after) != len(before) {
			t.Fatalf("victim accounts changed: before=%d after=%d (%+v)", len(before), len(after), after)
		}
		accs := fakeAccounts(t, env)
		if len(accs) != 1 || accs[0].UserID == victim.ID {
			t.Fatalf("fake provider accounts = %+v, want one not owned by the victim %s", accs, victim.ID)
		}
		var owner models.User
		if err := env.DB.Where("id = ?", accs[0].UserID).Take(&owner).Error; err != nil || owner.Email != attackerEmail {
			t.Fatalf("account owner = %+v (%v), want the attacker", owner, err)
		}

		// Step 6: the attacker's browser holds the attacker's session, not the victim's
		var sess struct {
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		}
		attacker.Get(t, "/get-session").JSON(t, &sess)
		if sess.User.ID == "" || sess.User.ID == victim.ID {
			t.Fatalf("attacker session user = %q (victim %q)", sess.User.ID, victim.ID)
		}
	})
}

// TestOAuthState_ReservedKeysInAdditionalData injects each reserved state key with a hostile value: the sign-in
// must still be a normal sign-in to the server-chosen callback URL, never an off-origin redirect or a link.
func TestOAuthState_ReservedKeysInAdditionalData(t *testing.T) {
	for key, value := range map[string]any{
		"callbackURL":   evil + "/cb",
		"codeVerifier":  "attacker-verifier",
		"errorURL":      evil + "/error",
		"newUserURL":    evil + "/new",
		"link":          map[string]any{"userId": "victim-id", "email": "fake.user@example.com"},
		"expiresAt":     1,
		"requestSignUp": false,
		"oauthState":    "attacker-state",
	} {
		t.Run(key, func(t *testing.T) {
			stateStrategies(t, func(t *testing.T, env *helpers.SecurityEnv) {
				r := env.SocialSignIn(t, env.NewBrowser(), map[string]any{
					"callbackURL":    "/dashboard",
					"additionalData": map[string]any{key: value, "legit": "kept"},
				})
				loc := redirectLocation(t, r)
				assertNotEvil(t, loc)
				if loc != "/dashboard" || r.Cookie("better-auth.session_token") == nil {
					t.Fatalf("location = %q, session cookie = %v; want a sign-in to /dashboard", loc, r.Cookie("better-auth.session_token"))
				}
				if accs := fakeAccounts(t, env); len(accs) != 1 || accs[0].UserID == "victim-id" {
					t.Fatalf("accounts = %+v", accs)
				}
			})
		})
	}
}

// TestOAuthState_AdditionalDataErrorURLDoesNotRedirectOffOrigin: a provider error redirects to the default
// error URL, not to additionalData.errorURL (an open redirect before the fix).
func TestOAuthState_AdditionalDataErrorURLDoesNotRedirectOffOrigin(t *testing.T) {
	stateStrategies(t, func(t *testing.T, env *helpers.SecurityEnv) {
		env.OAuth.SetAuthorizeError("access_denied")
		r := env.SocialSignIn(t, env.NewBrowser(), map[string]any{
			"callbackURL":    "/dashboard",
			"additionalData": map[string]any{"errorURL": evil + "/steal"},
		})
		loc := redirectLocation(t, r)
		assertNotEvil(t, loc)
		u, err := url.Parse(loc)
		if err != nil || u.Query().Get("error") != "access_denied" || !strings.HasPrefix(loc, "http://localhost:3000/api/auth/error") {
			t.Fatalf("location = %q, want the default error URL with error=access_denied", loc)
		}
	})
}

// TestOAuthState_AdditionalDataNewUserURLDoesNotRedirectOffOrigin: a new user goes to the callback URL, not
// to additionalData.newUserURL.
func TestOAuthState_AdditionalDataNewUserURLDoesNotRedirectOffOrigin(t *testing.T) {
	stateStrategies(t, func(t *testing.T, env *helpers.SecurityEnv) {
		r := env.SocialSignIn(t, env.NewBrowser(), map[string]any{
			"callbackURL":    "/dashboard",
			"additionalData": map[string]any{"newUserURL": evil + "/welcome"},
		})
		if loc := redirectLocation(t, r); loc != "/dashboard" {
			t.Fatalf("location = %q, want /dashboard", loc)
		}
	})
}

// TestOAuthState_LegitURLsStillWork: server-checked errorCallbackURL / newUserCallbackURL keep working and
// legit additionalData does not break the flow.
func TestOAuthState_LegitURLsStillWork(t *testing.T) {
	stateStrategies(t, func(t *testing.T, env *helpers.SecurityEnv) {
		body := map[string]any{
			"callbackURL":        "/dashboard",
			"newUserCallbackURL": "/welcome",
			"errorCallbackURL":   "/oops",
			"additionalData":     map[string]any{"plan": "pro", "nested": map[string]any{"a": []any{1, 2}}},
		}
		// new user → newUserCallbackURL
		if loc := redirectLocation(t, env.SocialSignIn(t, env.NewBrowser(), body)); loc != "/welcome" {
			t.Fatalf("new user location = %q, want /welcome", loc)
		}
		// returning user → callbackURL
		if loc := redirectLocation(t, env.SocialSignIn(t, env.NewBrowser(), body)); loc != "/dashboard" {
			t.Fatalf("returning user location = %q, want /dashboard", loc)
		}
		// provider error → errorCallbackURL
		env.OAuth.SetAuthorizeError("access_denied")
		if loc := redirectLocation(t, env.SocialSignIn(t, env.NewBrowser(), body)); !strings.HasPrefix(loc, "/oops?") {
			t.Fatalf("error location = %q, want /oops?...", loc)
		}
	})
}

// TestOAuthState_LinkSocialForgedLinkIgnored: on /link-social the server's link (the session user) wins
// over additionalData.link.
func TestOAuthState_LinkSocialForgedLinkIgnored(t *testing.T) {
	stateStrategies(t, func(t *testing.T, env *helpers.SecurityEnv) {
		// Step 1: the victim and a signed-in user whose email matches the provider identity
		victim := env.SignUp(t, helpers.UniqueEmail("victim"))
		me := env.SignUp(t, helpers.UniqueEmail("me"))
		env.OAuth.SetUser(socialtest.Profile{Sub: "me-sub", Email: me.Email, EmailVerified: true, Name: "Me"})

		// Step 2: /link-social with a forged link target
		r := me.Post(t, "/link-social", map[string]any{
			"provider":        helpers.FakeOAuthProviderID,
			"callbackURL":     "/settings",
			"disableRedirect": true,
			"additionalData":  map[string]any{"link": map[string]any{"userId": victim.ID, "email": me.Email}},
		})
		if r.Status != http.StatusOK {
			t.Fatalf("link-social: %d %s", r.Status, r.Body)
		}
		var out struct {
			URL string `json:"url"`
		}
		r.JSON(t, &out)
		if loc := redirectLocation(t, me.Get(t, env.Authorize(t, out.URL))); loc != "/settings" {
			t.Fatalf("link location = %q", loc)
		}

		// Step 3: linked to me, not to the victim
		accs := fakeAccounts(t, env)
		if len(accs) != 1 || accs[0].UserID != me.ID {
			t.Fatalf("accounts = %+v, want one owned by %s", accs, me.ID)
		}
	})
}

// tamperStoredState starts a database-strategy flow, then rewrites the stored state row with patch (a state
// written before the fix, or by anything else that bypassed the handler checks). It returns the callback path.
func tamperStoredState(t *testing.T, env *helpers.SecurityEnv, u *helpers.TestUser, patch map[string]any) string {
	t.Helper()
	// Step 1: start the flow and find the state value
	authURL := env.StartSocialFlow(t, u, map[string]any{"callbackURL": "/dashboard"})
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	// Step 2: patch the stored payload
	var v models.Verification
	if err := env.DB.Where("identifier = ?", state).Take(&v).Error; err != nil {
		t.Fatalf("state row: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(v.Value), &payload); err != nil {
		t.Fatal(err)
	}
	for k, val := range patch {
		payload[k] = val
	}
	raw, _ := json.Marshal(payload)
	if err := env.DB.Model(&models.Verification{}).Where("identifier = ?", state).Update("value", string(raw)).Error; err != nil {
		t.Fatal(err)
	}
	// Step 3: authorize at the provider
	return env.Authorize(t, authURL)
}

// TestOAuthState_CallbackRechecksStoredURLs: untrusted redirect targets in a stored state are never used
// (defense in depth for states created before the fix).
func TestOAuthState_CallbackRechecksStoredURLs(t *testing.T) {
	newEnv := func(t *testing.T) *helpers.SecurityEnv {
		return helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{OAuth: helpers.NewFakeOAuth(t)})
	}
	t.Run("newUserURL", func(t *testing.T) {
		env := newEnv(t)
		u := env.NewBrowser()
		r := u.Get(t, tamperStoredState(t, env, u, map[string]any{"newUserURL": evil + "/new"}))
		if loc := redirectLocation(t, r); loc != "/dashboard" {
			t.Fatalf("location = %q, want /dashboard", loc)
		}
	})
	t.Run("errorURL", func(t *testing.T) {
		env := newEnv(t)
		env.OAuth.SetAuthorizeError("access_denied")
		u := env.NewBrowser()
		loc := redirectLocation(t, u.Get(t, tamperStoredState(t, env, u, map[string]any{"errorURL": evil + "/err"})))
		assertNotEvil(t, loc)
		if !strings.HasPrefix(loc, "http://localhost:3000/api/auth/error?") {
			t.Fatalf("location = %q, want the default error URL", loc)
		}
	})
	t.Run("callbackURL", func(t *testing.T) {
		env := newEnv(t)
		u := env.NewBrowser()
		loc := redirectLocation(t, u.Get(t, tamperStoredState(t, env, u, map[string]any{"callbackURL": evil + "/cb"})))
		assertNotEvil(t, loc)
		if q, _ := url.Parse(loc); q == nil || q.Query().Get("error") != "no_callback_url" {
			t.Fatalf("location = %q, want error=no_callback_url", loc)
		}
	})
	t.Run("trusted values untouched", func(t *testing.T) {
		env := newEnv(t)
		u := env.NewBrowser()
		r := u.Get(t, tamperStoredState(t, env, u, map[string]any{"newUserURL": "http://localhost:3000/welcome"}))
		if loc := redirectLocation(t, r); loc != "http://localhost:3000/welcome" {
			t.Fatalf("location = %q, want the trusted newUserURL", loc)
		}
	})
}
