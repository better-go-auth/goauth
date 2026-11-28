package security

// Phase 5.5: bearer replaces a stale session cookie; bearer / jwt append to the response's
// Access-Control-Expose-Headers instead of overwriting it from the request header.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/better-go-auth/goauth/src/models/migration"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/better-go-auth/goauth/src/plugins/bearer"
	bearerconfig "github.com/better-go-auth/goauth/src/plugins/bearer/config"
	jwtplugin "github.com/better-go-auth/goauth/src/plugins/jwt"
	jwtconfig "github.com/better-go-auth/goauth/src/plugins/jwt/config"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"github.com/danielgtaylor/huma/v2"
)

// exposeFirst is a stand-in for a CORS layer: it sets Access-Control-Expose-Headers before the endpoint runs.
type exposeFirst struct{}

func (exposeFirst) ID() string                       { return "expose-first" }
func (exposeFirst) Migrator() migration.IMigrator    { return nil }
func (exposeFirst) Services() map[string]any         { return nil }
func (exposeFirst) Routes() []plugin.RouteDescriptor { return nil }
func (exposeFirst) Init(ictx *plugin.InitContext) error {
	ictx.Api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		ctx.SetHeader("Access-Control-Expose-Headers", "X-Custom")
		next(ctx)
	})
	return nil
}

func bearerEnv(t *testing.T, extra ...plugin.Plugin) *helpers.SecurityEnv {
	t.Helper()
	plugins := append([]plugin.Plugin{exposeFirst{}, bearer.New(bearerconfig.DefaultConfig())}, extra...)
	return helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Plugins: plugins})
}

// TestBearer_ReplacesStaleSessionCookie: a request that carries a revoked session cookie and a valid bearer
// token is authenticated as the bearer's user (it used to be refused because the cookie won).
func TestBearer_ReplacesStaleSessionCookie(t *testing.T) {
	env := bearerEnv(t)
	// Step 1: user A signs in, keeps the cookie header, then signs out (the cookie is now stale)
	a := env.SignUp(t, helpers.UniqueEmail("stale-a"))
	staleCookie := a.CookieHeader("session_token")
	if staleCookie == "" {
		t.Fatal("no session cookie to replay")
	}
	a.SignOut(t)
	// Step 2: user B signs in and gets a bearer token
	b := env.SignUp(t, helpers.UniqueEmail("stale-b"))
	r := env.NewBrowser().Post(t, "/sign-in/email", map[string]any{"email": b.Email, "password": b.Password})
	token := r.Header.Get("set-auth-token")
	if r.Status != http.StatusOK || token == "" {
		t.Fatalf("bearer sign-in: %d token=%q %s", r.Status, token, r.Body)
	}
	// Step 3: stale cookie + valid bearer
	cases := []struct {
		name    string
		headers map[string]string
		wantB   bool
	}{
		{"valid bearer alone", map[string]string{"Authorization": "Bearer " + token}, true},
		{"stale cookie + valid bearer", map[string]string{"Authorization": "Bearer " + token, "Cookie": staleCookie}, true},
		{"stale cookie + valid bearer (lowercase scheme)", map[string]string{"Authorization": "bearer " + token, "Cookie": staleCookie}, true},
		{"stale cookie alone", map[string]string{"Cookie": staleCookie}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := env.NewBrowser().Get(t, "/get-session", c.headers)
			if res.Status != http.StatusOK {
				t.Fatalf("status %d: %s", res.Status, res.Body)
			}
			isB := strings.Contains(string(res.Body), b.ID)
			if isB != c.wantB {
				t.Fatalf("session belongs to B = %v, want %v: %s", isB, c.wantB, res.Body)
			}
			// the stale cookie must never authenticate A
			if strings.Contains(string(res.Body), a.ID) {
				t.Fatalf("revoked session of A is accepted: %s", res.Body)
			}
		})
	}
}

// TestExposeHeaders_AppendedNotOverwritten: set-auth-token / set-auth-jwt are appended to what an earlier
// middleware exposed, and the request's own Access-Control-Expose-Headers value is never copied into the
// response.
func TestExposeHeaders_AppendedNotOverwritten(t *testing.T) {
	env := bearerEnv(t, jwtplugin.New(jwtconfig.DefaultConfig()))
	exposed := func(r interface{ Values(string) []string }) string {
		return strings.ToLower(strings.Join(r.Values("Access-Control-Expose-Headers"), ", "))
	}
	user := env.SignUp(t, helpers.UniqueEmail("expose"))
	for _, tc := range []struct {
		name, header, path string
		post               bool
		want               string
	}{
		{"bearer: sign-in", "", "/sign-in/email", true, "set-auth-token"},
		{"jwt: get-session", "", "/get-session", false, "set-auth-jwt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the request tries to inject its own expose list
			hdrs := map[string]string{"Access-Control-Expose-Headers": "x-request-injected"}
			browser := env.NewBrowser()
			var res interface {
				Values(string) []string
			}
			if tc.post {
				r := browser.Post(t, tc.path, map[string]any{"email": user.Email, "password": user.Password}, hdrs)
				if r.Status != http.StatusOK {
					t.Fatalf("status %d %s", r.Status, r.Body)
				}
				res = r.Header
			} else {
				r := user.Get(t, tc.path, hdrs)
				if r.Status != http.StatusOK {
					t.Fatalf("status %d %s", r.Status, r.Body)
				}
				res = r.Header
			}
			got := exposed(res)
			if !strings.Contains(got, "x-custom") {
				t.Fatalf("an earlier middleware's X-Custom was overwritten: %q", got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("%s not exposed: %q", tc.want, got)
			}
			if strings.Contains(got, "x-request-injected") {
				t.Fatalf("the request's Access-Control-Expose-Headers leaked into the response: %q", got)
			}
		})
	}
}
