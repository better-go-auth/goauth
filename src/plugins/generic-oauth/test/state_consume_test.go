package test

// Limitations fix: a provider callback that fails before the state is read (error param, missing code) used
// to leave the flow's state row behind until it expired. The state is now consumed on those paths too.

import (
	"context"
	"net/url"
	"testing"
)

func TestCallback_EarlyFailureConsumesState(t *testing.T) {
	stateStrategyEnvs(t, func(t *testing.T, e *env) {
		for _, tc := range []struct {
			name, query, code string
		}{
			{"provider error", "error=access_denied&error_description=nope", "access_denied"},
			{"missing code", "", "oAuth_code_missing"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// Step 1: start a flow (same browser, so the state cookie is present) and read its state
				authURL := e.startFlow(t, map[string]any{"callbackURL": "/ok"})
				u, err := url.Parse(authURL)
				if err != nil {
					t.Fatal(err)
				}
				state := u.Query().Get("state")
				if state == "" {
					t.Fatalf("no state in %s", authURL)
				}
				_, rowErr := e.s.Auth.Repositories().FindVerificationValue(context.Background(), state)
				cookieStrategy := rowErr != nil // the cookie strategy keeps no row
				if !cookieStrategy {
					// Step 2: the state row exists before the callback
					if v, _ := e.s.Auth.Repositories().FindVerificationValue(context.Background(), state); v == nil {
						t.Fatal("state row missing before the callback")
					}
				}
				// Step 3: the provider callback fails early; the redirect is the same as before
				q := "state=" + url.QueryEscape(state)
				if tc.query != "" {
					q = tc.query + "&" + q
				}
				expectErrorRedirect(t, e.s.Get(t, "/api/auth/oauth2/callback/fake?"+q), defaultErrorURL, tc.code)
				// Step 4: the state row is gone
				if !cookieStrategy {
					if v, err := e.s.Auth.Repositories().FindVerificationValue(context.Background(), state); err == nil && v != nil {
						t.Fatal("the state row was left behind")
					}
				}
			})
		}
	})
}
