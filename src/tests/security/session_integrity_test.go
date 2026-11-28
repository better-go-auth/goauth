package security

// Phase 2 focused integration tests (one per item, next to the revocation matrix):
//   - 2.3 (C4): a DB error while reading the session is a 5xx and does not clear the cookies;
//   - 2.4 (A HIGH-05): admin revoke-user-session clears secondary storage and fires SessionRevoked;
//   - 2.6 (A HIGH-03): the cookie cache rejects an expired session and RefreshCache never extends past expiry;
//   - 2.9 (A Medium 5a): a rememberMe=false session keeps browser-session cookies on get-session;
//   - 2.10 (C10): impersonation sessions default to 1h and are not extended by get-session;
//   - 2.11: access-token /refresh and access JWTs work in every storage layout (secondary storage only too).

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	accesstokendtos "github.com/better-go-auth/goauth/src/plugins/access-token/dtos"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"gorm.io/gorm"
)

// usersTable returns the table name of models.User in env's database.
func usersTable(t *testing.T, env *helpers.SecurityEnv) string {
	t.Helper()
	stmt := &gorm.Statement{DB: env.DB}
	if err := stmt.Parse(&models.User{}); err != nil {
		t.Fatal(err)
	}
	return stmt.Schema.Table
}

// clearsSessionCookie reports whether r deletes (or empties) the session_token cookie.
func clearsSessionCookie(r *compattest.Response) bool {
	c := r.Cookie("better-auth.session_token")
	return c != nil && (c.MaxAge < 0 || c.Value == "")
}

// TestGetSession_DBErrorIs5xxAndKeepsCookies is the C4 regression: before the fix a failing user lookup was
// "no session", so get-session answered 200 null and deleted the session cookies during a DB outage.
func TestGetSession_DBErrorIs5xxAndKeepsCookies(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: helpers.StorageDBOnly})
	u := env.SignUp(t, helpers.UniqueEmail("dberr"))
	if !u.HasSession(t) {
		t.Fatal("no session before the outage")
	}

	// Step 1: the users table "goes away" (every user query fails with a non-not-found error)
	table := usersTable(t, env)
	if err := env.DB.Exec("ALTER TABLE " + table + " RENAME TO " + table + "_offline").Error; err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			restored = true
			if err := env.DB.Exec("ALTER TABLE " + table + "_offline RENAME TO " + table).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(restore)

	// Step 2: get-session is a 5xx and keeps the cookies
	r := u.Get(t, "/get-session")
	if r.Status < 500 {
		t.Fatalf("get-session during the outage: %d %s, want 5xx", r.Status, r.Body)
	}
	if clearsSessionCookie(r) {
		t.Fatal("get-session cleared the session cookie on a 5xx")
	}
	// Step 3: a protected route is a 5xx too, not 401 (which clients treat as "signed out")
	if r := u.Get(t, "/list-sessions"); r.Status < 500 {
		t.Fatalf("protected route during the outage: %d %s, want 5xx", r.Status, r.Body)
	}

	// Step 4: once the DB is back the same cookies work again
	restore()
	if !u.HasSession(t) {
		t.Fatal("session lost after the outage")
	}
}

// revokedHookRecorder records SessionRevoked hook calls of an env.
type revokedHookRecorder struct {
	mu  sync.Mutex
	ids []string
}

func recordRevoked(env *helpers.SecurityEnv) *revokedHookRecorder {
	rec := &revokedHookRecorder{}
	env.Auth.Hooks().OnSessionRevoked(func(_ context.Context, s *models.Session) error {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if s != nil {
			rec.ids = append(rec.ids, s.ID)
		}
		return nil
	})
	return rec
}

func (r *revokedHookRecorder) has(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return contains(r.ids, id)
}

// TestAdminRevokeUserSession_GoesThroughSessionManager is the A HIGH-05 regression: before the fix the admin
// route deleted only the DB row, so the cached copy kept the session alive, the active-sessions index was
// stale and no SessionRevoked hook (access-token blacklist) ran.
func TestAdminRevokeUserSession_GoesThroughSessionManager(t *testing.T) {
	for _, form := range []string{"sessionToken", "id"} {
		t.Run(form, func(t *testing.T) {
			env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: helpers.StorageBoth, Admin: true})
			rec := recordRevoked(env)
			admin := env.CreateAdmin(t, helpers.UniqueEmail("admin"))
			victim := env.SignUp(t, helpers.UniqueEmail("victim"))
			sw, _ := env.Auth.Sessions().Get(t.Context(), victim.Token)

			// Step 1: revoke by token or id
			body := map[string]any{"sessionToken": victim.Token}
			if form == "id" {
				body = map[string]any{"id": sw.Session.ID}
			}
			if r := admin.Post(t, "/admin/revoke-user-session", body); r.Status != http.StatusOK {
				t.Fatalf("revoke-user-session: %d %s", r.Status, r.Body)
			}

			// Step 2: no cached copy, no index entry, hook fired, session dead
			if _, ok, _ := env.SecondaryStorage.Get(t.Context(), victim.Token); ok {
				t.Fatal("cached session survived the admin revocation")
			}
			if v, ok, _ := env.SecondaryStorage.Get(t.Context(), "active-sessions-"+victim.ID); ok {
				if s, _ := v.(string); strings.Contains(s, victim.Token) {
					t.Fatalf("active-sessions index still lists the token: %s", s)
				}
			}
			if !rec.has(sw.Session.ID) {
				t.Fatal("SessionRevoked hook did not fire")
			}
			if victim.HasSession(t) {
				t.Fatal("victim still signed in")
			}
		})
	}
}

// cookieCacheEnv is a DB-only server with a 5 minute cookie cache, RefreshCache in the last minute, and a
// controllable cookie-cache clock (offset from the real time). The sliding session refresh is off, so a
// session whose expiry the test shortens is not simply pushed out again.
func cookieCacheEnv(t *testing.T) (*helpers.SecurityEnv, *atomic.Int64) {
	t.Helper()
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		Storage: helpers.StorageDBOnly,
		Config: func(c *config.AuthConfig) {
			enabled := true
			c.Session.DisableSessionRefresh = true
			c.Session.CookieCache = &config.CookieCache{
				Enabled: &enabled, MaxAge: 5 * time.Minute,
				RefreshCache: &config.CookieCacheRefresh{Enabled: true, UpdateAge: time.Minute},
			}
		},
	})
	offset := &atomic.Int64{}
	env.Auth.Cookies().SetClock(func() time.Time { return time.Now().Add(time.Duration(offset.Load())) })
	return env, offset
}

// TestCookieCache_ExpiredSessionIsRejectedAndNeverRefreshedPastExpiry is the A HIGH-03 regression: before the
// fix the session_data cache ignored Session.ExpiresAt (an expired session stayed valid for MaxAge) and the
// stateless RefreshCache re-issued it for another MaxAge without asking the session store.
func TestCookieCache_ExpiredSessionIsRejectedAndNeverRefreshedPastExpiry(t *testing.T) {
	env, offset := cookieCacheEnv(t)
	u := env.SignUp(t, helpers.UniqueEmail("cc-expiry"))

	// Step 1: the session has 2 minutes left
	if err := env.DB.Model(&models.Session{}).Where("token = ?", u.Token).Update("expires_at", time.Now().Add(2*time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	tokenOnly := u.CookieHeader("session_token")

	// Step 2: a cache cookie written now is capped at the session's remaining 2 minutes
	r := env.NewBrowser().Get(t, "/get-session", map[string]string{"Cookie": tokenOnly})
	data := r.Cookie("better-auth.session_data")
	if r.Status != http.StatusOK || data == nil {
		t.Fatalf("get-session: %d %s (session_data %v)", r.Status, r.Body, data)
	}
	if data.MaxAge <= 0 || data.MaxAge > 120 {
		t.Fatalf("session_data Max-Age = %d, want at most the session's 120 s", data.MaxAge)
	}
	full := tokenOnly + "; better-auth.session_data=" + data.Value

	// Step 3: inside the refresh window the cache is re-validated, and the new cache is capped again
	offset.Store(int64(90 * time.Second))
	r = env.NewBrowser().Get(t, "/get-session", map[string]string{"Cookie": full})
	if r.Status != http.StatusOK {
		t.Fatalf("get-session in the refresh window: %d %s", r.Status, r.Body)
	}
	if c := r.Cookie("better-auth.session_data"); c != nil && c.MaxAge > 31 {
		t.Fatalf("refreshed session_data Max-Age = %d: extends past the session's expiry", c.MaxAge)
	}

	// Step 4: the session expires; its cache (still inside MaxAge) is rejected on every route
	if err := env.DB.Model(&models.Session{}).Where("token = ?", u.Token).Update("expires_at", time.Now().Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	offset.Store(int64(2*time.Minute + 10*time.Second))
	if st, id := (&revocationFixture{env: env}).getSessionUser(t, full); id != "" {
		t.Fatalf("get-session accepted the cache of an expired session: %d %q", st, id)
	}
	if r := env.NewBrowser().Get(t, "/list-sessions", map[string]string{"Cookie": full}); r.Status != http.StatusUnauthorized {
		t.Fatalf("protected route accepted the cache of an expired session: %d %s", r.Status, r.Body)
	}
}

// TestGetSession_DontRememberKeepsBrowserSessionCookies: a rememberMe=false session never gets a persistent
// session_token cookie from get-session (item 2.9; the refresh branch now passes dontRemember).
//
// Note: get-session does not slide dont_remember sessions at all (better-auth semantics, ShouldRefresh), so the
// hard-coded false the fix removed was not reachable through HTTP; this test guards the invariant.
func TestGetSession_DontRememberKeepsBrowserSessionCookies(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: helpers.StorageDBOnly})
	u := env.SignUp(t, helpers.UniqueEmail("dont-remember"))
	b := env.NewBrowser()
	b.Email, b.Password = u.Email, u.Password
	r := b.SignIn(t, map[string]any{"rememberMe": false})
	if r.Status != http.StatusOK || b.Cookie("dont_remember") == "" {
		t.Fatalf("sign-in rememberMe=false: %d %s", r.Status, r.Body)
	}
	before := env.DBSessionCount(t, u.ID)
	for i := 0; i < 2; i++ {
		r := b.Get(t, "/get-session")
		if r.Status != http.StatusOK || strings.TrimSpace(string(r.Body)) == "null" {
			t.Fatalf("get-session: %d %s", r.Status, r.Body)
		}
		if c := r.Cookie("better-auth.session_token"); c != nil && (c.MaxAge > 0 || !c.Expires.IsZero()) {
			t.Fatalf("get-session made the dont_remember cookie persistent: %+v", c)
		}
	}
	if env.DBSessionCount(t, u.ID) != before {
		t.Fatal("unexpected session rows")
	}
}

// TestImpersonation_DefaultsToOneHourAndIsNotExtended is the C10 regression: before the fix the default
// impersonation session lasted 7 days, and get-session's sliding refresh extended a short one to 7 days.
func TestImpersonation_DefaultsToOneHourAndIsNotExtended(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: helpers.StorageBoth, Admin: true})
	admin := env.CreateAdmin(t, helpers.UniqueEmail("admin"))
	target := env.SignUp(t, helpers.UniqueEmail("target"))

	// Step 1: impersonate; the session lasts about an hour
	r := admin.Post(t, "/admin/impersonate-user", map[string]any{"userId": target.ID})
	if r.Status != http.StatusOK {
		t.Fatalf("impersonate-user: %d %s", r.Status, r.Body)
	}
	var out struct {
		Session struct {
			ID        string    `json:"id"`
			ExpiresAt time.Time `json:"expiresAt"`
		} `json:"session"`
	}
	r.JSON(t, &out)
	if d := time.Until(out.Session.ExpiresAt); d > time.Hour+time.Minute || d < time.Hour-time.Minute {
		t.Fatalf("impersonation session expires in %v, want about 1h", d)
	}

	// Step 2: get-session (the admin browser now holds the impersonation cookie) does not extend it
	for i := 0; i < 2; i++ {
		gr := admin.Get(t, "/get-session")
		var got struct {
			Session struct {
				ID             string    `json:"id"`
				ExpiresAt      time.Time `json:"expiresAt"`
				ImpersonatedBy string    `json:"impersonatedBy"`
			} `json:"session"`
		}
		gr.JSON(t, &got)
		if got.Session.ID != out.Session.ID || got.Session.ImpersonatedBy != admin.ID {
			t.Fatalf("get-session is not the impersonation session: %s", gr.Body)
		}
		if !got.Session.ExpiresAt.Equal(out.Session.ExpiresAt) {
			t.Fatalf("impersonation session extended from %v to %v", out.Session.ExpiresAt, got.Session.ExpiresAt)
		}
	}
	var row models.Session
	if err := env.DB.Where("id = ?", out.Session.ID).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if time.Until(row.ExpiresAt) > time.Hour+time.Minute {
		t.Fatalf("stored expiry %v extended", row.ExpiresAt)
	}
}

// TestAccessToken_RefreshAndJWTInEveryStorageLayout is the item 2.11 regression: before the fix the
// access-token plugin read sessions from the DB session table, so with secondary storage only /refresh and
// every access JWT failed; with PreserveSessionInDatabase the kept rows could revive revoked sessions.
func TestAccessToken_RefreshAndJWTInEveryStorageLayout(t *testing.T) {
	forEachStorage(t, func(t *testing.T, mode helpers.SessionStorageMode) {
		env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: mode})
		pr := newProbes(t, env)
		l := login(t, env, "at-layout")

		// Step 1: the access JWT authenticates (core route and both middlewares)
		if id := sessionUserID(t, env, map[string]string{"Authorization": "Bearer " + l.access}); id != l.user.ID {
			t.Fatalf("access JWT authenticates %q, want %q", id, l.user.ID)
		}
		pr.expect(t, "access JWT", "Bearer "+l.access, true)

		// Step 2: /refresh exchanges the refresh token for a new pair (rotated by default)
		rr := env.NewBrowser().Post(t, "/refresh", map[string]any{"token": l.refresh})
		var refreshed struct {
			Body accesstokendtos.LegacySignInResponse `json:"body"`
		}
		rr.JSON(t, &refreshed)
		if rr.Status != http.StatusCreated || refreshed.Body.AuthTokens == nil {
			t.Fatalf("refresh: %d %s", rr.Status, rr.Body)
		}
		next := refreshed.Body.AuthTokens
		pr.expect(t, "refreshed access JWT", "Bearer "+next.AccessToken, true)
		if next.RefreshToken != l.refresh {
			if r := env.NewBrowser().Post(t, "/refresh", map[string]any{"token": l.refresh}); r.Status < 400 {
				t.Fatalf("rotated-out refresh token still works: %d %s", r.Status, r.Body)
			}
		}

		// Step 3: core /sign-out with the access JWT kills the session and its JWTs
		if r := env.NewBrowser().Post(t, "/sign-out", nil, map[string]string{"Authorization": "Bearer " + next.AccessToken}); r.Status != http.StatusOK {
			t.Fatalf("sign-out: %d %s", r.Status, r.Body)
		}
		pr.expect(t, "access JWT after logout", "Bearer "+next.AccessToken, false)
		if got, _ := env.Auth.Sessions().Get(t.Context(), next.RefreshToken); got != nil {
			t.Fatal("session live after sign-out")
		}
		if r := env.NewBrowser().Post(t, "/refresh", map[string]any{"token": next.RefreshToken}); r.Status < 400 {
			t.Fatalf("refresh after sign-out: %d %s", r.Status, r.Body)
		}
	})
}
