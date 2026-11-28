package test

// Phase 5.4: OAuth/OIDC validation: exp and sub required on id_tokens, userinfo bound to the id_token's
// subject, escaped Discord scopes.

import (
	"strings"
	"testing"

	"github.com/better-go-auth/goauth/src/plugins/social/providers"
	"github.com/better-go-auth/goauth/src/plugins/social/socialtest"
)

// TestIDTokenVerification_RequiresExpAndSub: signature, issuer and audience are fine, but a token without
// exp (it would never expire) or with an empty or missing sub is refused.
func TestIDTokenVerification_RequiresExpAndSub(t *testing.T) {
	fake := socialtest.New("cid", "secret")
	defer fake.Close()
	o := opts()
	o.JWKSEndpoint = fake.JWKSEndpoint()
	p := providers.Generic(providers.GenericOptions{ProviderID: "fake", Issuer: fake.Issuer, ProviderOptions: o}).(providers.IDTokenVerifier)
	prof := socialtest.Profile{Sub: "s1", Email: "e@x.com", EmailVerified: true, Name: "N"}

	cases := []struct {
		name   string
		prof   socialtest.Profile
		extra  map[string]any
		wantOK bool
	}{
		{"valid", prof, nil, true},
		{"missing exp", prof, map[string]any{"exp": nil}, false},
		{"expired", prof, map[string]any{"exp": int64(1)}, false},
		{"missing sub", socialtest.Profile{Email: "e@x.com", Name: "N"}, map[string]any{"sub": nil}, false},
		{"empty sub", socialtest.Profile{Sub: "", Email: "e@x.com", Name: "N"}, map[string]any{"sub": ""}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, _ := p.VerifyIDToken(ctx, fake.SignIDToken(c.prof, "", c.extra), "")
			if ok != c.wantOK {
				t.Fatalf("VerifyIDToken = %v, want %v", ok, c.wantOK)
			}
		})
	}
}

// TestGenericUserInfo_SubMustMatchIDToken: when the id_token carries no email the profile comes from the
// userinfo endpoint, whose subject has to be the id_token's (a client may supply an access token that
// belongs to somebody else).
func TestGenericUserInfo_SubMustMatchIDToken(t *testing.T) {
	fake := socialtest.New("cid", "secret")
	defer fake.Close()
	srv := apiServer(t, map[string]any{"/userinfo": map[string]any{"sub": "victim-sub", "email": "victim@x.com", "name": "Victim", "email_verified": true}})
	o := opts()
	o.UserInfoEndpoint = srv.URL + "/userinfo"
	p := providers.Generic(providers.GenericOptions{ProviderID: "fake", ProviderOptions: o})

	cases := []struct {
		name   string
		idSub  string
		wantID string // "" = refused
	}{
		{"same subject", "victim-sub", "victim-sub"},
		{"different subject", "attacker-sub", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// an id_token without email forces the userinfo path
			idToken := fake.SignIDToken(socialtest.Profile{Sub: c.idSub, Name: "x"}, "", map[string]any{"email": nil})
			res, err := p.GetUserInfo(ctx, providers.UserInfoInput{OAuth2Tokens: providers.OAuth2Tokens{AccessToken: "tok", IDToken: idToken}})
			if err != nil {
				t.Fatal(err)
			}
			if c.wantID == "" {
				if res != nil {
					t.Fatalf("userinfo of another subject was accepted: %+v", res.User)
				}
				return
			}
			if res == nil || res.User.ID != c.wantID {
				t.Fatalf("expected user %s, got %+v", c.wantID, res)
			}
		})
	}
}

// TestDiscordAuthorizationURL_EscapesScopes: a scope cannot inject query parameters into the URL.
func TestDiscordAuthorizationURL_EscapesScopes(t *testing.T) {
	evil := "identify&redirect_uri=https://evil.example/cb&client_id=evil#frag"
	o := opts()
	o.Scope = []string{evil}
	p := providers.Discord(providers.DiscordOptions{ProviderOptions: o})
	u, err := p.CreateAuthorizationURL(ctx, providers.AuthorizationURLInput{State: "st", RedirectURI: "http://app/cb", Scopes: []string{"a b&c"}})
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if got := q["redirect_uri"]; len(got) != 1 || got[0] != "http://app/cb" {
		t.Fatalf("redirect_uri was injected: %v (%s)", got, u)
	}
	if got := q["client_id"]; len(got) != 1 || got[0] != "cid" {
		t.Fatalf("client_id was injected: %v", got)
	}
	if u.Fragment != "" {
		t.Fatalf("fragment injected: %q", u.Fragment)
	}
	scopes := strings.Fields(q.Get("scope"))
	found := false
	for _, s := range scopes {
		if s == evil {
			found = true
		}
	}
	if !found {
		t.Fatalf("scope was altered: %q", q.Get("scope"))
	}
}
