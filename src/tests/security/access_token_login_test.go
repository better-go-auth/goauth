package security

// Phase 1, item 1.2 (finding A CRIT-02): the access-token POST /login must run the AfterSignIn interceptors
// like core POST /sign-in/email, so a user with two-factor enabled gets the challenge instead of a JWT pair.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/models/migration"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	accesstoken "github.com/better-go-auth/goauth/src/plugins/access-token"
	accesstokendtos "github.com/better-go-auth/goauth/src/plugins/access-token/dtos"
	atservices "github.com/better-go-auth/goauth/src/plugins/access-token/services"
	twofactor "github.com/better-go-auth/goauth/src/plugins/two-factor"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// testUA / testIP are the request metadata /login must store on its session.
const (
	testUA = "phase1-test-agent/1.0"
	testIP = "203.0.113.7"
)

// signInRecorder is a plugin whose AfterSignIn interceptor records every sign-in session (and optionally
// fails). Installed before two-factor, it sees the temporary session /login creates.
type signInRecorder struct {
	mu       sync.Mutex
	sessions []dtos.SessionWithUser
	paths    []string
	fail     error
}

func (p *signInRecorder) ID() string                       { return "test-sign-in-recorder" }
func (p *signInRecorder) Migrator() migration.IMigrator    { return nil }
func (p *signInRecorder) Services() map[string]any         { return nil }
func (p *signInRecorder) Routes() []plugin.RouteDescriptor { return nil }
func (p *signInRecorder) Init(ictx *plugin.InitContext) error {
	ictx.Hooks.OnAfterSignIn(func(_ context.Context, ev plugin.SignInEvent) (*plugin.SignInChallenge, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if ev.Session != nil {
			p.sessions = append(p.sessions, *ev.Session)
		}
		p.paths = append(p.paths, ev.Path)
		return nil, p.fail
	})
	return nil
}

// last returns the most recent recorded sign-in session.
func (p *signInRecorder) last(t *testing.T) dtos.SessionWithUser {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sessions) == 0 {
		t.Fatal("no sign-in was recorded")
	}
	return p.sessions[len(p.sessions)-1]
}

// loginEnv is a server with the recorder and two-factor (in that order) for one storage mode.
func loginEnv(t *testing.T, mode helpers.SessionStorageMode) (*helpers.SecurityEnv, *signInRecorder) {
	t.Helper()
	rec := &signInRecorder{}
	tf := twofactor.New(tfconfig.Config{})
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: mode, Plugins: []plugin.Plugin{rec, tf}})
	env.TwoFactorPlugin = tf
	return env, rec
}

// forEachStorage runs fn for every session storage layout.
func forEachStorage(t *testing.T, fn func(t *testing.T, mode helpers.SessionStorageMode)) {
	for _, mode := range helpers.AllSessionStorageModes {
		t.Run(string(mode), func(t *testing.T) { fn(t, mode) })
	}
}

// postLogin posts the legacy /login from u's browser with a user agent and a forwarded client IP.
func postLogin(t *testing.T, u *helpers.TestUser) *compattest.Response {
	t.Helper()
	return u.Post(t, "/login", map[string]any{"info": u.Email, "password": u.Password},
		map[string]string{"User-Agent": testUA, "X-Forwarded-For": testIP})
}

// atPlugin returns the env's access-token plugin.
func atPlugin(t *testing.T, env *helpers.SecurityEnv) *accesstoken.Plugin {
	t.Helper()
	p, ok := env.Auth.Plugin(accesstoken.PluginID).(*accesstoken.Plugin)
	if !ok || p == nil {
		t.Fatal("access-token plugin not installed")
	}
	return p
}

// sessionOf returns the get-session user id for a request carrying headers ("" = no session).
func sessionUserID(t *testing.T, env *helpers.SecurityEnv, headers map[string]string) string {
	t.Helper()
	var out *struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	r := env.NewBrowser().Get(t, "/get-session", headers)
	if r.Status != http.StatusOK {
		return ""
	}
	r.JSON(t, &out)
	if out == nil {
		return ""
	}
	return out.User.ID
}

// assertSessionDead checks that a recorded session can no longer be used in any way: it is gone from the
// session manager, its token is not a refresh token, and an access JWT for its id is rejected.
//
// With PreserveSessionInDatabase the session manager still resurrects a deleted session from the kept DB row
// (finding A HIGH-02 / C1, fix plan item 2.1, Phase 2), so steps 1 and 2 are skipped in that layout; the
// blacklist check (step 3) applies to every layout.
func assertSessionDead(t *testing.T, env *helpers.SecurityEnv, sw dtos.SessionWithUser) {
	t.Helper()
	if env.Storage != helpers.StorageBothPreserve {
		assertSessionGone(t, env, sw)
	}
	// Step 3: a JWT for its id (as if one had been issued) is rejected
	tokens, err := atPlugin(t, env).SessionService().Tokens(&sw.Session, sw.User.Role)
	if err != nil {
		t.Fatal(err)
	}
	if id := sessionUserID(t, env, map[string]string{"Authorization": "Bearer " + tokens.AccessToken}); id != "" {
		t.Fatalf("JWT of the temporary session still authenticates %s", id)
	}
}

// assertSessionGone checks steps 1 and 2 of assertSessionDead.
func assertSessionGone(t *testing.T, env *helpers.SecurityEnv, sw dtos.SessionWithUser) {
	t.Helper()
	// Step 1: gone from every store
	if got, _ := env.Auth.Sessions().Get(t.Context(), sw.Session.Token); got != nil {
		t.Fatalf("temporary session %s still live", sw.Session.ID)
	}
	if n := env.DBSessionCount(t, sw.User.ID); n != 0 {
		t.Fatalf("user has %d session rows, want 0", n)
	}
	// Step 2: its token does not refresh
	if r := env.NewBrowser().Post(t, "/refresh", map[string]any{"token": sw.Session.Token}); r.Status < 400 {
		t.Fatalf("refresh with the temporary session token: %d %s", r.Status, r.Body)
	}
}

// accessTokensNeedDB reports whether the layout lacks session rows. The access-token plugin resolves refresh
// tokens and access JWTs through the session table (FindByRefreshToken, resolveLiveSessionByID), so with
// secondary storage only neither works at all; that pre-existing limitation is outside Phase 1.
func accessTokensNeedDB(mode helpers.SessionStorageMode) bool {
	return mode == helpers.StorageSecondaryOnly
}

// TestAccessTokenLogin_TwoFactorUserGetsChallengeNotTokens is the A CRIT-02 regression: before the fix
// /login issued a JWT pair to a 2FA user straight after the password check.
func TestAccessTokenLogin_TwoFactorUserGetsChallengeNotTokens(t *testing.T) {
	forEachStorage(t, func(t *testing.T, mode helpers.SessionStorageMode) {
		env, rec := loginEnv(t, mode)
		u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-login"))

		// Step 1: /login answers 200 with the challenge inside the legacy envelope
		r := postLogin(t, u.TestUser)
		if r.Status != http.StatusOK {
			t.Fatalf("login: %d %s", r.Status, r.Body)
		}
		var out struct {
			Body struct {
				TwoFactorRedirect bool     `json:"twoFactorRedirect"`
				TwoFactorMethods  []string `json:"twoFactorMethods"`
			} `json:"body"`
			Status int    `json:"status"`
			Code   string `json:"code"`
		}
		r.JSON(t, &out)
		if !out.Body.TwoFactorRedirect || len(out.Body.TwoFactorMethods) != 1 || out.Body.TwoFactorMethods[0] != "totp" || out.Status != http.StatusOK {
			t.Fatalf("challenge body = %s", r.Body)
		}

		// Step 2: no credential of any kind in the body or cookies
		for _, s := range []string{"access_token", "refresh_token", "authTokens", "auth_tokens", `"token"`} {
			if strings.Contains(string(r.Body), s) {
				t.Fatalf("challenge body leaks %s: %s", s, r.Body)
			}
		}
		for _, name := range []string{"access-token", "refresh-token"} {
			if c := r.Cookie(name); c != nil {
				t.Fatalf("challenge sets %s cookie", name)
			}
		}
		if c := r.Cookie("better-auth.session_token"); c != nil && c.MaxAge >= 0 && c.Value != "" {
			t.Fatalf("challenge sets a live session cookie: %+v", c)
		}
		if c := r.Cookie("better-auth.two_factor"); c == nil || c.Value == "" {
			t.Fatal("challenge did not set the two_factor cookie")
		}

		// Step 3: the interceptors saw core's /sign-in/email path, and the temporary session is dead
		if rec.paths[len(rec.paths)-1] != atservices.LoginSignInPath {
			t.Fatalf("interceptor path = %q", rec.paths[len(rec.paths)-1])
		}
		assertSessionDead(t, env, rec.last(t))

		// Step 4: the challenge is completable: verify-totp → session token → /refresh → JWT pair
		if accessTokensNeedDB(mode) {
			return
		}
		vr := u.Post(t, "/two-factor/verify-totp", map[string]any{"code": u.TOTP()})
		if vr.Status != http.StatusOK {
			t.Fatalf("verify-totp: %d %s", vr.Status, vr.Body)
		}
		var verified struct {
			Token string `json:"token"`
		}
		vr.JSON(t, &verified)
		rr := env.NewBrowser().Post(t, "/refresh", map[string]any{"token": verified.Token})
		var refreshed struct {
			Body accesstokendtos.LegacySignInResponse `json:"body"`
		}
		rr.JSON(t, &refreshed)
		if rr.Status != http.StatusCreated || refreshed.Body.AuthTokens == nil || refreshed.Body.AuthTokens.AccessToken == "" {
			t.Fatalf("refresh after 2FA: %d %s", rr.Status, rr.Body)
		}
	})
}

// TestAccessTokenLogin_NonTwoFactorUserGetsTokensWithMeta: a plain user still gets the JWT pair, and the
// session /login creates records the client IP and user agent (SessionMeta was empty before the fix).
func TestAccessTokenLogin_NonTwoFactorUserGetsTokensWithMeta(t *testing.T) {
	forEachStorage(t, func(t *testing.T, mode helpers.SessionStorageMode) {
		env, rec := loginEnv(t, mode)
		u := env.SignUp(t, helpers.UniqueEmail("plain-login"))

		// Step 1: 201 with the JWT pair in the body and as cookies
		r := postLogin(t, u)
		var out struct {
			Body accesstokendtos.LegacySignInResponse `json:"body"`
		}
		r.JSON(t, &out)
		if r.Status != http.StatusCreated || out.Body.AuthTokens == nil || out.Body.AuthTokens.AccessToken == "" ||
			out.Body.AuthTokens.RefreshToken == "" || out.Body.User == nil || out.Body.User.ID != u.ID {
			t.Fatalf("login: %d %s", r.Status, r.Body)
		}
		if r.Cookie("access-token") == nil || r.Cookie("refresh-token") == nil {
			t.Fatal("login did not set the token cookies")
		}

		// Step 2: the interceptor ran (and let it through) with the session that backs the tokens
		sw := rec.last(t)
		if sw.Session.Token != out.Body.AuthTokens.RefreshToken {
			t.Fatalf("recorded session %s is not the refresh token's", sw.Session.ID)
		}

		// Step 3: the session carries the request metadata
		live, err := env.Auth.Sessions().Get(t.Context(), out.Body.AuthTokens.RefreshToken)
		if err != nil || live == nil {
			t.Fatalf("session of the refresh token: %v", err)
		}
		if live.Session.IPAddress == nil || *live.Session.IPAddress != testIP {
			t.Fatalf("ipAddress = %v, want %s", live.Session.IPAddress, testIP)
		}
		if live.Session.UserAgent == nil || *live.Session.UserAgent != testUA {
			t.Fatalf("userAgent = %v, want %s", live.Session.UserAgent, testUA)
		}

		// Step 4: the access JWT authenticates
		if accessTokensNeedDB(mode) {
			return
		}
		if id := sessionUserID(t, env, map[string]string{"Authorization": "Bearer " + out.Body.AuthTokens.AccessToken}); id != u.ID {
			t.Fatalf("JWT authenticates %q, want %q", id, u.ID)
		}
	})
}

// TestAccessTokenLogin_TrustedDeviceGetsTokensAndRotatedCookie: a valid trust_device cookie skips the
// challenge (like core sign-in) and the rotated trust_device cookie is passed through on /login.
func TestAccessTokenLogin_TrustedDeviceGetsTokensAndRotatedCookie(t *testing.T) {
	env, _ := loginEnv(t, helpers.StorageBoth)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-trusted"))

	// Step 1: core sign-in → challenge → verify with trustDevice → trust_device cookie in the jar
	if r := u.SignIn(t); r.Status != http.StatusOK || !strings.Contains(string(r.Body), "twoFactorRedirect") {
		t.Fatalf("core sign-in: %d %s", r.Status, r.Body)
	}
	if r := u.Post(t, "/two-factor/verify-totp", map[string]any{"code": u.TOTP(), "trustDevice": true}); r.Status != http.StatusOK {
		t.Fatalf("verify-totp: %d %s", r.Status, r.Body)
	}
	trusted := u.Cookie("trust_device")
	if trusted == "" {
		t.Fatal("no trust_device cookie after verify-totp with trustDevice")
	}
	u.SignOut(t)

	// Step 2: /login from the trusted browser gets tokens and a rotated trust_device cookie
	r := postLogin(t, u.TestUser)
	var out struct {
		Body accesstokendtos.LegacySignInResponse `json:"body"`
	}
	r.JSON(t, &out)
	if r.Status != http.StatusCreated || out.Body.AuthTokens == nil || out.Body.AuthTokens.AccessToken == "" {
		t.Fatalf("trusted login: %d %s", r.Status, r.Body)
	}
	rotated := r.Cookie("better-auth.trust_device")
	if rotated == nil || rotated.Value == "" || rotated.Value == trusted {
		t.Fatalf("trust_device not rotated: %+v (old %q)", rotated, trusted)
	}

	// Step 3: a browser without the trust cookie is still challenged
	other := env.NewBrowser()
	other.Email, other.Password = u.Email, u.Password
	if r := postLogin(t, other); r.Status != http.StatusOK || !strings.Contains(string(r.Body), "twoFactorRedirect") {
		t.Fatalf("untrusted login: %d %s", r.Status, r.Body)
	}
}

// TestAccessTokenLogin_InterceptorErrorFailsClosed: when an interceptor fails, /login issues no tokens and
// leaves no usable session.
func TestAccessTokenLogin_InterceptorErrorFailsClosed(t *testing.T) {
	rec := &signInRecorder{}
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Plugins: []plugin.Plugin{rec}})
	u := env.SignUp(t, helpers.UniqueEmail("hook-fail"))
	rec.mu.Lock()
	rec.fail = errors.New("interceptor down")
	rec.mu.Unlock()

	r := postLogin(t, u)
	if r.Status < 500 || strings.Contains(string(r.Body), "access_token") || r.Cookie("access-token") != nil {
		t.Fatalf("login with a failing interceptor: %d %s", r.Status, r.Body)
	}
	sw := rec.last(t)
	if got, _ := env.Auth.Sessions().Get(t.Context(), sw.Session.Token); got != nil {
		t.Fatal("session left live after the interceptor failed")
	}
}

// TestAccessTokenLogin_ServiceReturnsChallenge: Go callers of AuthService.Login get the challenge, no tokens.
func TestAccessTokenLogin_ServiceReturnsChallenge(t *testing.T) {
	env, rec := loginEnv(t, helpers.StorageBoth)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-service"))

	res, err := atPlugin(t, env).AuthService().Login(context.Background(), accesstokendtos.LoginData{LoginInfo: u.Email, Password: u.Password})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if res.Body.AuthTokens != nil || !res.Body.Challenge.Replaces() || res.Status != http.StatusOK {
		t.Fatalf("Login = %+v, want a challenge without tokens", res)
	}
	assertSessionDead(t, env, rec.last(t))

	// wrong password is still an error, with no challenge
	if _, err := atPlugin(t, env).AuthService().Login(context.Background(), accesstokendtos.LoginData{LoginInfo: u.Email, Password: "wrong-password-123"}); err == nil {
		t.Fatal("wrong password accepted")
	}
}
