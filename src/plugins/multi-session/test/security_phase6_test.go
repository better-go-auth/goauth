package test

// Phase 6.6 regression test: the multi-session sign-out hook revokes the device sessions only for a
// successful /sign-out. The endpoint itself has no way to answer 4xx over HTTP in these tests (origin / CSRF
// refusals are written before the after hooks run), so the response hooks are triggered directly with the
// status a refused sign-out would carry.

import (
	"context"
	"net/http"
	"testing"

	"github.com/better-go-auth/goauth/src/plugins"
	msconfig "github.com/better-go-auth/goauth/src/plugins/multi-session/config"
)

func TestMultiSessionSignOut_OnlySuccessfulResponseRevokesDevices(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		wantLive   bool
		wantCookie bool // the multi-session cookies survive in the (simulated) response
	}{
		{"400", http.StatusBadRequest, true, true},
		{"403 origin refusal", http.StatusForbidden, true, true},
		{"422", http.StatusUnprocessableEntity, true, true},
		{"500", http.StatusInternalServerError, true, true},
		{"200", http.StatusOK, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, msconfig.MultiSessionConfig{})
			b := newBrowser()
			a := e.signUp(t, b, "p6-a@example.com")
			bb := e.signUp(t, b, "p6-b@example.com")

			// Step 1: run the response hooks for a /sign-out answered with tc.status
			ev := plugins.NewResponseEvent(context.Background(), "/sign-out", tc.status, b.header(), nil, nil, nil)
			e.Auth.Hooks().TriggerResponse(ev)

			// Step 2: the device sessions are revoked only when the sign-out succeeded
			for label, token := range map[string]string{"first": a.Token, "second": bb.Token} {
				if got := e.sessionExists(t, token); got != tc.wantLive {
					t.Errorf("status %d: %s device session live = %v, want %v", tc.status, label, got, tc.wantLive)
				}
			}
			written := len(ev.SetCookies)
			if tc.wantCookie && written != 0 {
				t.Errorf("status %d: the hook wrote %d Set-Cookie entries, want none", tc.status, written)
			}
			if !tc.wantCookie && written == 0 {
				t.Errorf("status %d: the hook expired no multi-session cookie", tc.status)
			}
		})
	}
}
