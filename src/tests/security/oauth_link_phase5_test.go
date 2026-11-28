package security

// Phase 5.3: the social and generic-oauth plugins share one link policy and one atomic state consume; errors
// are surfaced; POST callbacks (form_post) skip the origin check; an empty mapped username is not stored.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/models"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	genericoauth "github.com/better-go-auth/goauth/src/plugins/generic-oauth"
	goconfig "github.com/better-go-auth/goauth/src/plugins/generic-oauth/config"
	socialconfig "github.com/better-go-auth/goauth/src/plugins/social/config"
	"github.com/better-go-auth/goauth/src/plugins/social/socialtest"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// linkRepos wraps the core repositories: it can fail UpdateAccount and hold concurrent state reads together.
type linkRepos struct {
	*helpers.VerificationReadBarrier
	failUpdateAccount atomic.Bool
}

func (r *linkRepos) UpdateAccount(ctx context.Context, id string, data map[string]interface{}) (*models.Account, error) {
	if r.failUpdateAccount.Load() {
		return nil, errors.New("injected UpdateAccount failure")
	}
	return r.IAuthRepos.UpdateAccount(ctx, id, data)
}

// oauthFlavor drives one of the two plugins that share the link/state code.
type oauthFlavor struct {
	name string
	// callbackBase is the callback route prefix ("/callback" or "/oauth2/callback").
	callbackBase string
	// signInPath and linkPath start the flows.
	signInPath, linkPath string
	// env builds a server for this plugin with the account linking policy mutated by linking.
	env func(t *testing.T, linking func(*socialconfig.AccountLinking), mapProfile func(map[string]any) map[string]any) (*helpers.SecurityEnv, *socialtest.Provider, *linkRepos)
	// signInBody and linkBody are the request bodies.
	signInBody, linkBody func() map[string]any
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func oauthFlavors() []oauthFlavor {
	return []oauthFlavor{
		{
			name: "social", callbackBase: "/callback", signInPath: "/sign-in/social", linkPath: "/link-social",
			signInBody: func() map[string]any {
				return map[string]any{"provider": "fake", "callbackURL": "/dash", "disableRedirect": true}
			},
			linkBody: func() map[string]any {
				return map[string]any{"provider": "fake", "callbackURL": "/settings", "disableRedirect": true}
			},
			env: func(t *testing.T, linking func(*socialconfig.AccountLinking), mapProfile func(map[string]any) map[string]any) (*helpers.SecurityEnv, *socialtest.Provider, *linkRepos) {
				fake := helpers.NewFakeOAuth(t)
				repos := &linkRepos{VerificationReadBarrier: &helpers.VerificationReadBarrier{}}
				env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
					OAuth:  fake,
					Social: func(c *socialconfig.SocialConfig) { linking(&c.AccountLinking) },
					Repos: func(r repo_interfaces.IAuthRepos) repo_interfaces.IAuthRepos {
						repos.IAuthRepos = r
						return repos
					},
				})
				return env, fake.Provider, repos
			},
		},
		{
			name: "generic-oauth", callbackBase: "/oauth2/callback", signInPath: "/sign-in/oauth2", linkPath: "/oauth2/link",
			signInBody: func() map[string]any {
				return map[string]any{"providerId": "fake", "callbackURL": "/dash", "disableRedirect": true}
			},
			linkBody: func() map[string]any { return map[string]any{"providerId": "fake", "callbackURL": "/settings"} },
			env: func(t *testing.T, linking func(*socialconfig.AccountLinking), mapProfile func(map[string]any) map[string]any) (*helpers.SecurityEnv, *socialtest.Provider, *linkRepos) {
				fake := helpers.NewFakeOAuth(t)
				cfg := goconfig.Config{Providers: []goconfig.ProviderConfig{{
					ProviderID: "fake", AuthorizationURL: fake.AuthorizationEndpoint(), TokenURL: fake.TokenEndpoint(),
					UserInfoURL: fake.UserInfoEndpoint(), ClientID: fake.ClientID, ClientSecret: fake.ClientSecret,
					Scopes: []string{"openid", "email", "profile"}, PKCE: true, MapProfileToUser: mapProfile,
				}}}
				linking(&cfg.AccountLinking)
				repos := &linkRepos{VerificationReadBarrier: &helpers.VerificationReadBarrier{}}
				env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
					Plugins: []plugin.Plugin{genericoauth.New(cfg)},
					Repos: func(r repo_interfaces.IAuthRepos) repo_interfaces.IAuthRepos {
						repos.IAuthRepos = r
						return repos
					},
				})
				fake.SetRedirectBase(env.URL)
				return env, fake.Provider, repos
			},
		},
	}
}

// startAuthURL posts path with body from u and returns the authorization URL of the response.
func startAuthURL(t *testing.T, u *helpers.TestUser, path string, body map[string]any) string {
	t.Helper()
	r := u.Post(t, path, body)
	if r.Status != http.StatusOK {
		t.Fatalf("%s: %d %s", path, r.Status, r.Body)
	}
	var out struct {
		URL string `json:"url"`
	}
	r.JSON(t, &out)
	if out.URL == "" {
		t.Fatalf("%s returned no url: %s", path, r.Body)
	}
	return out.URL
}

// authorizeAt visits the provider's authorization URL and returns the callback path+query on the server.
func authorizeAt(t *testing.T, env *helpers.SecurityEnv, authURL string) string {
	t.Helper()
	resp, err := noRedirect.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, env.URL) {
		t.Fatalf("authorize: %d %q", resp.StatusCode, loc)
	}
	return strings.TrimPrefix(loc, env.URL)
}

// errorOf returns the ?error= code of a redirect response ("" when it is not an error redirect).
func errorOf(t *testing.T, r *compattest.Response) string {
	t.Helper()
	if r.Status != http.StatusFound {
		t.Fatalf("expected a redirect, got %d %s", r.Status, r.Body)
	}
	u, err := url.Parse(r.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("error")
}

// TestOAuthLink_PolicyIsSharedBetweenPlugins: linking a provider account to the session user obeys
// AccountLinking.Enabled and the emailVerified / trusted-provider rule in both plugins (generic-oauth used
// to ignore both).
func TestOAuthLink_PolicyIsSharedBetweenPlugins(t *testing.T) {
	disabled := false
	cases := []struct {
		name      string
		linking   func(*socialconfig.AccountLinking)
		providerV bool // provider reports the email as verified
		wantErr   string
	}{
		{"enabled, verified email", func(*socialconfig.AccountLinking) {}, true, ""},
		{"linking disabled", func(l *socialconfig.AccountLinking) { l.Enabled = &disabled }, true, "unable_to_link_account"},
		{"unverified provider email", func(*socialconfig.AccountLinking) {}, false, "unable_to_link_account"},
		{"unverified but trusted provider", func(l *socialconfig.AccountLinking) { l.TrustedProviders = []string{"fake"} }, false, ""},
		{"linking disabled beats trust", func(l *socialconfig.AccountLinking) {
			l.Enabled = &disabled
			l.TrustedProviders = []string{"fake"}
		}, false, "unable_to_link_account"},
	}
	for _, fl := range oauthFlavors() {
		for _, c := range cases {
			t.Run(fl.name+"/"+c.name, func(t *testing.T) {
				env, fake, _ := fl.env(t, c.linking, nil)
				me := env.SignUp(t, helpers.UniqueEmail("link"))
				fake.SetUser(socialtest.Profile{Sub: "sub-" + me.ID, Email: me.Email, EmailVerified: c.providerV, Name: "Linker"})
				cb := authorizeAt(t, env, startAuthURL(t, me, fl.linkPath, fl.linkBody()))
				r := me.Get(t, cb)
				if got := errorOf(t, r); got != c.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got, c.wantErr, r.Header.Get("Location"))
				}
				var n int64
				env.DB.Model(&models.Account{}).Where("user_id = ? AND provider_id = ?", me.ID, "fake").Count(&n)
				if (c.wantErr == "") != (n == 1) {
					t.Fatalf("account rows = %d with error %q", n, c.wantErr)
				}
			})
		}
	}
}

// TestOAuthLink_UpdateAccountFailureSurfaces: re-linking an existing account whose token refresh cannot be
// stored is an error redirect, not a silent success.
func TestOAuthLink_UpdateAccountFailureSurfaces(t *testing.T) {
	for _, fl := range oauthFlavors() {
		t.Run(fl.name, func(t *testing.T) {
			env, fake, repos := fl.env(t, func(*socialconfig.AccountLinking) {}, nil)
			me := env.SignUp(t, helpers.UniqueEmail("relink"))
			fake.SetUser(socialtest.Profile{Sub: "sub-" + me.ID, Email: me.Email, EmailVerified: true, Name: "Re"})
			// Step 1: the first link creates the account
			if got := errorOf(t, me.Get(t, authorizeAt(t, env, startAuthURL(t, me, fl.linkPath, fl.linkBody())))); got != "" {
				t.Fatalf("first link: %s", got)
			}
			// Step 2: the second link refreshes the tokens; with the write failing it must say so
			repos.failUpdateAccount.Store(true)
			if got := errorOf(t, me.Get(t, authorizeAt(t, env, startAuthURL(t, me, fl.linkPath, fl.linkBody())))); got != "unable_to_link_account" {
				t.Fatalf("re-link with a failing UpdateAccount: error = %q", got)
			}
			// Step 3: and works again once the store recovers
			repos.failUpdateAccount.Store(false)
			if got := errorOf(t, me.Get(t, authorizeAt(t, env, startAuthURL(t, me, fl.linkPath, fl.linkBody())))); got != "" {
				t.Fatalf("re-link after recovery: %s", got)
			}
		})
	}
}

// TestOAuthState_ConcurrentConsumeIsSingleUse: with the database state strategy, N concurrent callbacks that
// all read the state row before any deletes it still produce exactly one session.
func TestOAuthState_ConcurrentConsumeIsSingleUse(t *testing.T) {
	const n = 6
	for _, fl := range oauthFlavors() {
		t.Run(fl.name, func(t *testing.T) {
			env, fake, repos := fl.env(t, func(*socialconfig.AccountLinking) {}, nil)
			fake.SetUser(socialtest.Profile{Sub: "race-sub", Email: helpers.UniqueEmail("race"), EmailVerified: true, Name: "Racer"})
			browser := env.NewBrowser()
			authURL := startAuthURL(t, browser, fl.signInPath, fl.signInBody())
			// n different authorization codes for the one state (the provider's codes are single use, so a
			// replay of one code would fail at the token endpoint whatever the state does)
			callbacks := make([]string, n)
			for i := range callbacks {
				callbacks[i] = authorizeAt(t, env, authURL)
			}
			repos.Arm(mustQuery(t, callbacks[0], "state"), n)

			var mu sync.Mutex
			var sessions, errs int
			helpers.RunConcurrently(n, func(i int) {
				r := browser.Get(t, callbacks[i])
				mu.Lock()
				defer mu.Unlock()
				if r.Status == http.StatusFound && r.Cookie("better-auth.session_token") != nil {
					sessions++
				} else {
					errs++
				}
			})
			if sessions != 1 || errs != n-1 {
				t.Fatalf("sessions = %d, rejected = %d, want exactly 1 and %d", sessions, errs, n-1)
			}
		})
	}
}

func mustQuery(t *testing.T, pathQuery, key string) string {
	t.Helper()
	u, err := url.Parse(pathQuery)
	if err != nil || u.Query().Get(key) == "" {
		t.Fatalf("no %s in %q", key, pathQuery)
	}
	return u.Query().Get(key)
}

// TestOAuthCallback_PostFormSkipsOriginCheck: response_mode=form_post providers POST the callback cross-site.
// The POST route must redirect to the GET callback instead of answering 403 INVALID_ORIGIN.
func TestOAuthCallback_PostFormSkipsOriginCheck(t *testing.T) {
	for _, fl := range oauthFlavors() {
		t.Run(fl.name, func(t *testing.T) {
			env, _, _ := fl.env(t, func(*socialconfig.AccountLinking) {}, nil)
			form := url.Values{"code": {"c0de"}, "state": {"st4te"}}.Encode()
			req, _ := http.NewRequest(http.MethodPost, env.URL+helpers.AuthBasePath+fl.callbackBase+"/fake", strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "https://appleid.apple.com")
			resp, err := noRedirect.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			loc := resp.Header.Get("Location")
			if resp.StatusCode != http.StatusFound || !strings.Contains(loc, fl.callbackBase+"/fake?") ||
				!strings.Contains(loc, "code=c0de") || !strings.Contains(loc, "state=st4te") {
				t.Fatalf("status %d, location %q", resp.StatusCode, loc)
			}
		})
	}
}

// TestOAuthSignIn_EmptyMappedUsernameNotStored: two different provider users that both map to username ""
// can sign up; the empty username stays NULL instead of colliding on the unique index.
func TestOAuthSignIn_EmptyMappedUsernameNotStored(t *testing.T) {
	// only generic-oauth has mapProfileToUser
	fl := oauthFlavors()[1]
	mapper := func(p map[string]any) map[string]any { return map[string]any{"username": ""} }
	env, fake, _ := fl.env(t, func(*socialconfig.AccountLinking) {}, mapper)
	for i, label := range []string{"first", "second"} {
		email := helpers.UniqueEmail(label)
		fake.SetUser(socialtest.Profile{Sub: "sub-" + label, Email: email, EmailVerified: true, Name: "User " + label})
		browser := env.NewBrowser()
		cb := authorizeAt(t, env, startAuthURL(t, browser, fl.signInPath, fl.signInBody()))
		r := browser.Get(t, cb)
		if got := errorOf(t, r); got != "" || r.Cookie("better-auth.session_token") == nil {
			t.Fatalf("user %d (%s) could not sign up: error=%q", i, label, got)
		}
		var u models.User
		if err := env.DB.Where("email = ?", strings.ToLower(email)).Take(&u).Error; err != nil {
			t.Fatal(err)
		}
		if u.Username != nil {
			t.Fatalf("empty username stored as %q", *u.Username)
		}
	}
}
