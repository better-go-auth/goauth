package test

// Phase 6.6 regression test (C11d): when the database refuses the emailVerified update, the sign-in still
// works but the response (and the session cache) must not claim the email is verified.

import (
	"context"
	"errors"
	"net/http"
	"testing"

	goauth "github.com/better-go-auth/goauth"
	"github.com/better-go-auth/goauth/src/app/repository/gormauth"
	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/models"
	mlconfig "github.com/better-go-auth/goauth/src/plugins/magic-link/config"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
)

// failVerifiedRepos refuses every user update that sets EmailVerified.
type failVerifiedRepos struct{ repo_interfaces.IAuthRepos }

func (f failVerifiedRepos) UpdateUser(ctx context.Context, id string, data map[string]interface{}) (*models.User, error) {
	if _, ok := data["EmailVerified"]; ok {
		return nil, errors.New("injected: update failed")
	}
	return f.IAuthRepos.UpdateUser(ctx, id, data)
}

func TestMagicLinkVerify_FailedVerifiedUpdateIsNotClaimedLocally(t *testing.T) {
	cases := []struct {
		name         string
		failUpdate   bool
		wantVerified bool
	}{
		{"update fails", true, false},
		{"update succeeds (guard)", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var extra []compattest.Option
			if tc.failUpdate {
				extra = append(extra, compattest.Option(func(o *goauth.GoAuthOptions) {
					o.Repositories = failVerifiedRepos{gormauth.NewAuthRepos(compattest.DB(*o))}
				}))
			}
			e := newEnv(t, mlconfig.MagicLinkConfig{}, nil, extra...)
			createUser(t, e.s, "p6-unverified@example.com", false)
			data := e.signIn(t, map[string]any{"email": "p6-unverified@example.com"})

			// Step 1: the link still signs the user in
			res := e.s.Get(t, verifyPath+"?token="+data.Token)
			if res.Status != http.StatusOK {
				t.Fatalf("verify: %d %s", res.Status, res.Body)
			}
			var body struct {
				Token string `json:"token"`
				User  struct {
					EmailVerified bool `json:"emailVerified"`
				} `json:"user"`
			}
			res.JSON(t, &body)
			if body.Token == "" {
				t.Fatalf("no session token: %s", res.Body)
			}
			// Step 2: the response and the stored row agree
			if body.User.EmailVerified != tc.wantVerified {
				t.Fatalf("response emailVerified = %v, want %v", body.User.EmailVerified, tc.wantVerified)
			}
			if got := findUser(t, e.s, "p6-unverified@example.com").EmailVerified; got != tc.wantVerified {
				t.Fatalf("stored emailVerified = %v, want %v", got, tc.wantVerified)
			}
			// Step 3: so does the session the link created
			sw, err := e.s.Auth.Sessions().Get(context.Background(), body.Token)
			if err != nil || sw == nil {
				t.Fatalf("session not found: %v", err)
			}
			if sw.User.EmailVerified != tc.wantVerified {
				t.Fatalf("session user emailVerified = %v, want %v", sw.User.EmailVerified, tc.wantVerified)
			}
		})
	}
}
