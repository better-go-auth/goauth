package security

// Phase 2 (revocation and session integrity, fix plan items 2.1–2.11): one table-driven matrix
//
//	actions × session storage layouts × {without, with cookie cache}
//
// After every revoking action the victim's old session must be dead on every path a client can use:
// GET /get-session (full old cookies and session_token alone), a protected core route, an access-token JWT
// for the session through both access-token middlewares, POST /refresh with the old token, and the user's
// session list (session manager and, when another device survives, its /list-sessions).
//
// With the cookie cache, a stale session_data cookie is still accepted by the read-only resolver until the
// cache expires (better-auth's documented trade-off: revocation reaches other devices after at most MaxAge).
// The matrix therefore checks (a) inside the RefreshCache window /get-session re-validates instead of
// re-issuing the stale cache (item 2.6), and (b) once the cache has expired every route rejects the cookies.

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// cookieCacheMaxAge / cookieCacheRefreshAge configure the cookie-cache variant of the matrix.
const (
	cookieCacheMaxAge     = 5 * time.Minute
	cookieCacheRefreshAge = time.Minute
	newPassword           = "NewPassword123456!"
)

// resetSink records the password-reset tokens SendResetPassword receives.
type resetSink struct {
	mu     sync.Mutex
	tokens map[string]string
}

func (s *resetSink) send(data config.ResetPasswordData, _ *http.Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens == nil {
		s.tokens = map[string]string{}
	}
	s.tokens[strings.ToLower(data.User.Email)] = data.Token
	return nil
}

func (s *resetSink) token(email string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens[strings.ToLower(email)]
}

// revocationFixture is one server with a victim session (browser victim), a second session of the same
// user (browser other) and an admin.
type revocationFixture struct {
	env         *helpers.SecurityEnv
	probes      *probes
	resets      *resetSink
	cookieCache bool
	clockOffset *atomic.Int64

	victim, other, admin *helpers.TestUser

	// the victim session's credentials, captured before the action
	oldToken      string
	oldSessionID  string
	oldCookies    string // session_token (+ session_data with the cookie cache)
	oldTokenOnly  string // session_token alone
	oldAccessJWT  string // an access-token JWT for the session
	victimUserID  string
	victimSession dtos.SessionWithUser
}

// newRevocationFixture starts a server for mode (with or without the cookie cache) and signs the users in.
func newRevocationFixture(t *testing.T, mode helpers.SessionStorageMode, cookieCache bool) *revocationFixture {
	t.Helper()
	f := &revocationFixture{resets: &resetSink{}, cookieCache: cookieCache, clockOffset: &atomic.Int64{}}
	// Step 1: the server (admin plugin, password reset that revokes sessions, optional cookie cache)
	f.env = helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		Storage: mode,
		Admin:   true,
		Config: func(c *config.AuthConfig) {
			c.EmailAndPassword.RevokeSessionsOnPasswordReset = true
			c.EmailAndPassword.SendResetPassword = f.resets.send
			if cookieCache {
				enabled := true
				c.Session.CookieCache = &config.CookieCache{
					Enabled:      &enabled,
					MaxAge:       cookieCacheMaxAge,
					RefreshCache: &config.CookieCacheRefresh{Enabled: true, UpdateAge: cookieCacheRefreshAge},
				}
			}
		},
	})
	// Step 2: a controllable clock for the cookie cache (only the cache: sessions live for days)
	offset := f.clockOffset
	f.env.Auth.Cookies().SetClock(func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
	f.probes = newProbes(t, f.env)

	// Step 3: the victim (browser victim), a second device of the same user and an admin
	f.victim = f.env.SignUp(t, helpers.UniqueEmail("victim"))
	f.other = f.victim.SignInNewBrowser(t)
	f.admin = f.env.CreateAdmin(t, helpers.UniqueEmail("admin"))
	f.victimUserID = f.victim.ID

	// Step 4: capture the victim session's credentials
	f.oldToken = f.victim.Token
	f.oldCookies = f.victim.CookieHeader()
	f.oldTokenOnly = f.victim.CookieHeader("session_token")
	if cookieCache && !strings.Contains(f.oldCookies, "session_data=") {
		t.Fatalf("cookie cache on but no session_data cookie: %q", f.oldCookies)
	}
	sw, err := f.env.Auth.Sessions().Get(t.Context(), f.oldToken)
	if err != nil || sw == nil {
		t.Fatalf("victim session: %v", err)
	}
	f.victimSession = *sw
	f.oldSessionID = sw.Session.ID
	tokens, err := atPlugin(t, f.env).SessionService().Tokens(&sw.Session, sw.User.Role)
	if err != nil {
		t.Fatal(err)
	}
	f.oldAccessJWT = tokens.AccessToken
	return f
}

// getSessionUser returns the get-session user id for a Cookie header ("" = null body).
func (f *revocationFixture) getSessionUser(t *testing.T, cookie string) (int, string) {
	t.Helper()
	r := f.env.NewBrowser().Get(t, "/get-session", map[string]string{"Cookie": cookie})
	if r.Status != http.StatusOK {
		return r.Status, ""
	}
	var out *struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	r.JSON(t, &out)
	if out == nil {
		return r.Status, ""
	}
	return r.Status, out.User.ID
}

// listedIDs returns the session ids in a /list-sessions body.
func listedIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var list []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("list-sessions body: %v %s", err, body)
	}
	ids := make([]string, len(list))
	for i, s := range list {
		ids[i] = s.ID
	}
	return ids
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// assertVictimAlive is the sanity check before the action: every probe accepts the victim session, so the
// "dead" checks afterwards are not vacuous.
func (f *revocationFixture) assertVictimAlive(t *testing.T) {
	t.Helper()
	if _, id := f.getSessionUser(t, f.oldCookies); id != f.victimUserID {
		t.Fatalf("before: get-session (cookies) = %q", id)
	}
	if _, id := f.getSessionUser(t, f.oldTokenOnly); id != f.victimUserID {
		t.Fatalf("before: get-session (token only) = %q", id)
	}
	if r := f.env.NewBrowser().Get(t, "/list-sessions", map[string]string{"Cookie": f.oldCookies}); r.Status != http.StatusOK {
		t.Fatalf("before: list-sessions: %d %s", r.Status, r.Body)
	} else if !contains(listedIDs(t, r.Body), f.oldSessionID) {
		t.Fatalf("before: list-sessions misses the victim session: %s", r.Body)
	}
	f.probes.expect(t, "before: access JWT", "Bearer "+f.oldAccessJWT, true)
	if got, _ := f.env.Auth.Sessions().Get(t.Context(), f.oldToken); got == nil {
		t.Fatal("before: session manager has no victim session")
	}
}

// assertVictimDead checks every path after the action.
func (f *revocationFixture) assertVictimDead(t *testing.T, othersAlive bool) {
	t.Helper()
	ctx := t.Context()

	// Step 1 (cookie cache): inside the RefreshCache window /get-session must re-validate the stale cache
	// against the session manager, not re-issue it (item 2.6)
	if f.cookieCache {
		f.clockOffset.Store(int64(cookieCacheMaxAge - cookieCacheRefreshAge + time.Second))
		if st, id := f.getSessionUser(t, f.oldCookies); id != "" {
			t.Fatalf("get-session in the refresh window revived the stale cookie cache: %d %q", st, id)
		}
		// Step 1b: then let the cache expire; from here on every route must reject the cookies
		f.clockOffset.Store(int64(cookieCacheMaxAge + time.Second))
	}

	// Step 2: GET /get-session answers 200 null for the old cookies and for session_token alone
	for name, cookie := range map[string]string{"cookies": f.oldCookies, "token only": f.oldTokenOnly} {
		st, id := f.getSessionUser(t, cookie)
		if id != "" || st != http.StatusOK {
			t.Fatalf("get-session (%s) after revocation: status %d user %q", name, st, id)
		}
	}

	// Step 3: a protected core route rejects the old cookies
	if r := f.env.NewBrowser().Get(t, "/list-sessions", map[string]string{"Cookie": f.oldCookies}); r.Status != http.StatusUnauthorized {
		t.Fatalf("protected route with the old cookies: %d %s", r.Status, r.Body)
	}

	// Step 4: an access-token JWT for the session is rejected by both middlewares
	f.probes.expect(t, "access JWT after revocation", "Bearer "+f.oldAccessJWT, false)

	// Step 5: the old token is no refresh token
	if r := f.env.NewBrowser().Post(t, "/refresh", map[string]any{"token": f.oldToken}); r.Status < 400 {
		t.Fatalf("refresh with the old token: %d %s", r.Status, r.Body)
	}

	// Step 6: the session manager neither returns nor lists it
	if got, err := f.env.Auth.Sessions().Get(ctx, f.oldToken); err != nil || got != nil {
		t.Fatalf("session manager Get after revocation: %v %v", got, err)
	}
	list, err := f.env.Auth.Sessions().List(ctx, f.victimUserID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.ID == f.oldSessionID || s.Token == f.oldToken {
			t.Fatalf("session manager still lists the revoked session %s", s.ID)
		}
	}

	// Step 7: a surviving device does not see it in /list-sessions either
	if othersAlive {
		r := f.other.Get(t, "/list-sessions")
		if r.Status != http.StatusOK {
			t.Fatalf("surviving device list-sessions: %d %s", r.Status, r.Body)
		}
		if ids := listedIDs(t, r.Body); contains(ids, f.oldSessionID) || len(ids) == 0 {
			t.Fatalf("surviving device lists %v (revoked %s)", ids, f.oldSessionID)
		}
	}
}

// revocationAction is one way of revoking the victim session.
type revocationAction struct {
	name string
	// othersAlive: the user's second device keeps (or gets a replacement) session
	othersAlive bool
	// skip returns a reason to skip the action in a layout ("" = run)
	skip func(mode helpers.SessionStorageMode) string
	run  func(t *testing.T, f *revocationFixture)
}

func expectOK(t *testing.T, what string, status int, body []byte) {
	t.Helper()
	if status != http.StatusOK {
		t.Fatalf("%s: %d %s", what, status, body)
	}
}

var revocationActions = []revocationAction{
	{
		name: "sign-out", othersAlive: true,
		run: func(t *testing.T, f *revocationFixture) {
			r := f.victim.Post(t, "/sign-out", nil)
			expectOK(t, "sign-out", r.Status, r.Body)
		},
	},
	{
		name: "revoke-session", othersAlive: true,
		run: func(t *testing.T, f *revocationFixture) {
			r := f.other.Post(t, "/revoke-session", map[string]any{"token": f.oldToken})
			expectOK(t, "revoke-session", r.Status, r.Body)
		},
	},
	{
		name: "revoke-sessions",
		run: func(t *testing.T, f *revocationFixture) {
			r := f.other.Post(t, "/revoke-sessions", nil)
			expectOK(t, "revoke-sessions", r.Status, r.Body)
		},
	},
	{
		name: "revoke-other-sessions", othersAlive: true,
		run: func(t *testing.T, f *revocationFixture) {
			r := f.other.Post(t, "/revoke-other-sessions", nil)
			expectOK(t, "revoke-other-sessions", r.Status, r.Body)
		},
	},
	{
		name: "admin revoke-user-session by token", othersAlive: true,
		run: func(t *testing.T, f *revocationFixture) {
			r := f.admin.Post(t, "/admin/revoke-user-session", map[string]any{"sessionToken": f.oldToken})
			expectOK(t, "admin revoke-user-session", r.Status, r.Body)
		},
	},
	{
		name: "admin revoke-user-session by id", othersAlive: true,
		run: func(t *testing.T, f *revocationFixture) {
			r := f.admin.Post(t, "/admin/revoke-user-session", map[string]any{"id": f.oldSessionID})
			expectOK(t, "admin revoke-user-session (id)", r.Status, r.Body)
		},
	},
	{
		name: "admin ban-user",
		run: func(t *testing.T, f *revocationFixture) {
			r := f.admin.Post(t, "/admin/ban-user", map[string]any{"userId": f.victimUserID})
			expectOK(t, "admin ban-user", r.Status, r.Body)
		},
	},
	{
		name: "password reset (RevokeSessionsOnPasswordReset)",
		run: func(t *testing.T, f *revocationFixture) {
			b := f.env.NewBrowser()
			r := b.Post(t, "/request-password-reset", map[string]any{"email": f.victim.Email, "redirectTo": "http://localhost:3000/reset"})
			expectOK(t, "request-password-reset", r.Status, r.Body)
			tok := f.resets.token(f.victim.Email)
			if tok == "" {
				t.Fatal("no reset token was sent")
			}
			r = b.Post(t, "/reset-password", map[string]any{"newPassword": newPassword, "token": tok})
			expectOK(t, "reset-password", r.Status, r.Body)
		},
	},
	{
		name: "change-password revokeOtherSessions", othersAlive: true,
		run: func(t *testing.T, f *revocationFixture) {
			r := f.other.Post(t, "/change-password", map[string]any{
				"currentPassword": f.other.Password, "newPassword": newPassword, "revokeOtherSessions": true,
			})
			expectOK(t, "change-password", r.Status, r.Body)
		},
	},
}

// TestRevocationMatrix is the Phase 2 "done when" test: every revoking action, in every session storage
// layout, with and without the cookie cache, leaves the old session dead on every path.
func TestRevocationMatrix(t *testing.T) {
	for _, action := range revocationActions {
		t.Run(action.name, func(t *testing.T) {
			for _, mode := range helpers.AllSessionStorageModes {
				t.Run(string(mode), func(t *testing.T) {
					if action.skip != nil {
						if reason := action.skip(mode); reason != "" {
							t.Skip(reason)
						}
					}
					for _, cc := range []bool{false, true} {
						name := "no cookie cache"
						if cc {
							name = "cookie cache"
						}
						t.Run(name, func(t *testing.T) {
							// Step 1: a server and a live victim session that every probe accepts
							f := newRevocationFixture(t, mode, cc)
							f.assertVictimAlive(t)
							// Step 2: revoke
							action.run(t, f)
							// Step 3: dead everywhere
							f.assertVictimDead(t, action.othersAlive)
						})
					}
				})
			}
		})
	}
}

// TestAdminRevokeSessionByIDUnknown: an id no live session has is a 404 in every layout, never a silent success.
func TestAdminRevokeSessionByIDUnknown(t *testing.T) {
	for _, mode := range helpers.AllSessionStorageModes {
		t.Run(string(mode), func(t *testing.T) {
			f := newRevocationFixture(t, mode, false)
			r := f.admin.Post(t, "/admin/revoke-user-session", map[string]any{"id": "no-such-session-id"})
			if r.Status != 404 {
				t.Fatalf("unknown session id: status %d, want 404 (%s)", r.Status, r.Body)
			}
			// the victim session was not touched
			f.assertVictimAlive(t)
		})
	}
}
