package test

// Limitations fix: the access-token plugin's cookie injection replaces an existing session cookie like the
// bearer plugin does, so a stale (or another user's) cookie cannot outvote a valid access token.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// sessionUserID returns the user the core session endpoint resolves for the headers ("" when none).
func sessionUserID(t *testing.T, e *httpEnv, headers map[string]string) string {
	t.Helper()
	r := e.do(http.MethodGet, "/api/auth/get-session", nil, headers)
	var out struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	_ = json.Unmarshal(r.body, &out)
	return out.User.ID
}

func TestAccessToken_ReplacesStaleSessionCookie(t *testing.T) {
	e := newHTTPEnv(t, true)
	// Step 1: user A's access token authenticates as A
	accessA, _ := e.signUpAndLogin("cookie-a@example.com")
	userA := sessionUserID(t, e, map[string]string{"Authorization": "Bearer " + accessA})
	if userA == "" {
		t.Fatal("access token alone did not authenticate")
	}

	// Step 2: user B signs in with a cookie; that cookie is "another user's session cookie"
	r := e.do(http.MethodPost, "/api/auth/sign-up/email", map[string]any{"name": "B", "email": "cookie-b@example.com", "password": "Password123!"}, nil)
	cookieB := r.cookie("better-auth.session_token")
	if cookieB == nil {
		t.Fatalf("no session cookie for user B (sign-up answered %d %s)", r.status, r.body)
	}
	foreign := cookieB.Name + "=" + cookieB.Value
	stale := "better-auth.session_token=stale-value.bad-signature"

	for name, cookie := range map[string]string{"stale cookie": stale, "another user's cookie": foreign} {
		t.Run(name, func(t *testing.T) {
			headers := map[string]string{"Authorization": "Bearer " + accessA, "Cookie": cookie + "; theme=dark"}
			// Step 3: the request authenticates as the token's session
			if got := sessionUserID(t, e, headers); got != userA {
				t.Fatalf("authenticated as %q, want the token's user %q", got, userA)
			}
			// Step 4: the handler chain sees the token's session cookie instead of the old one; unrelated cookies stay
			seen := e.do(http.MethodGet, "/api/test/seen-cookie", nil, headers).header.Get("X-Seen-Cookie")
			if strings.Contains(seen, cookie) || strings.Count(seen, "better-auth.session_token=") != 1 || !strings.Contains(seen, "theme=dark") {
				t.Fatalf("session cookie not replaced, handlers saw %q", seen)
			}
		})
	}
}
