package security

// Phase 1, item 1.3 (finding N2): the access-token HTTPMiddleware (net/http) must apply the same checks as the
// Huma middleware (blacklist / revocation, live session, session exists), through one shared validation.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	constant "github.com/better-go-auth/goauth/src/common/consts"
	"github.com/better-go-auth/goauth/src/models"
	accesstokendtos "github.com/better-go-auth/goauth/src/plugins/access-token/dtos"
	"github.com/better-go-auth/goauth/src/plugins/access-token/jwttoken"
	"github.com/better-go-auth/goauth/src/providers/token"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

// probes calls a protected net/http handler (HTTPMiddleware) and a protected Huma operation (Middleware) of
// the env's access-token plugin and reports whether each one saw CtxClaims.
type probes struct {
	httpHandler http.Handler
	humaMux     *http.ServeMux
}

func newProbes(t *testing.T, env *helpers.SecurityEnv) *probes {
	t.Helper()
	p := atPlugin(t, env)
	// Step 1: the net/http probe
	httpHandler := p.HTTPMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ok := r.Context().Value(constant.CtxClaims.Str()).(token.CustomClaims)
		_ = json.NewEncoder(w).Encode(map[string]bool{"claims": ok})
	}))
	// Step 2: the Huma probe (its own API, guarded by the plugin's Huma middleware)
	mux := http.NewServeMux()
	api := humago.New(mux, huma.DefaultConfig("probe", "test"))
	api.UseMiddleware(p.Middleware())
	type out struct {
		Body struct {
			Claims bool `json:"claims"`
		}
	}
	huma.Register(api, huma.Operation{OperationID: "probe", Method: http.MethodGet, Path: "/probe"}, func(ctx context.Context, _ *struct{}) (*out, error) {
		o := &out{}
		_, o.Body.Claims = ctx.Value(constant.CtxClaims.Str()).(token.CustomClaims)
		return o, nil
	})
	return &probes{httpHandler: httpHandler, humaMux: mux}
}

// verdicts returns (net/http accepted, Huma accepted) for an Authorization header value ("" = none).
func (p *probes) verdicts(t *testing.T, authorization string) (bool, bool) {
	t.Helper()
	call := func(h http.Handler) bool {
		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body struct {
			Claims bool `json:"claims"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("probe: %d %s", rec.Code, rec.Body)
		}
		return body.Claims
	}
	return call(p.httpHandler), call(p.humaMux)
}

// expect asserts both middlewares give want for authorization (the parity check).
func (p *probes) expect(t *testing.T, name, authorization string, want bool) {
	t.Helper()
	httpOK, humaOK := p.verdicts(t, authorization)
	if httpOK != humaOK {
		t.Fatalf("%s: middlewares disagree: HTTPMiddleware=%v Huma=%v", name, httpOK, humaOK)
	}
	if httpOK != want {
		t.Fatalf("%s: accepted=%v, want %v", name, httpOK, want)
	}
}

// loggedIn is one /login result.
type loggedIn struct {
	user    *helpers.TestUser
	access  string
	refresh string
	session *models.Session
}

// login signs a new user up and logs in through /login.
func login(t *testing.T, env *helpers.SecurityEnv, label string) *loggedIn {
	t.Helper()
	u := env.SignUp(t, helpers.UniqueEmail(label))
	r := postLogin(t, u)
	var out struct {
		Body accesstokendtos.LegacySignInResponse `json:"body"`
	}
	r.JSON(t, &out)
	if r.Status != http.StatusCreated || out.Body.AuthTokens == nil {
		t.Fatalf("login: %d %s", r.Status, r.Body)
	}
	l := &loggedIn{user: u, access: out.Body.AuthTokens.AccessToken, refresh: out.Body.AuthTokens.RefreshToken}
	var s models.Session
	if err := env.DB.Where("token = ?", l.refresh).Take(&s).Error; err == nil {
		l.session = &s
	}
	return l
}

// sign signs claims with the plugin's access secret (or secret when set) for ttl.
func sign(t *testing.T, env *helpers.SecurityEnv, claims token.CustomClaims, ttl time.Duration, secret ...string) string {
	t.Helper()
	key := atPlugin(t, env).AccessSecret()
	if len(secret) > 0 {
		key = secret[0]
	}
	raw, err := jwttoken.SignWithExpiry(key, &claims, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// dbModes are the layouts in which access JWTs work at all (see accessTokensNeedDB).
var dbModes = []helpers.SessionStorageMode{helpers.StorageDBOnly, helpers.StorageBoth, helpers.StorageBothPreserve}

// TestHTTPMiddleware_RejectsRevokedSessions is the N2 regression: before the fix HTTPMiddleware checked only
// the JWT signature, so these revoked JWTs kept setting CtxClaims until they expired.
func TestHTTPMiddleware_RejectsRevokedSessions(t *testing.T) {
	for _, mode := range dbModes {
		t.Run(string(mode), func(t *testing.T) {
			env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: mode})
			pr := newProbes(t, env)
			ctx := t.Context()

			t.Run("valid token passes", func(t *testing.T) {
				l := login(t, env, "valid")
				pr.expect(t, "valid", "Bearer "+l.access, true)
				pr.expect(t, "lower-case scheme", "bearer "+l.access, true)
			})
			t.Run("signed out", func(t *testing.T) {
				l := login(t, env, "signout")
				pr.expect(t, "before sign-out", "Bearer "+l.access, true)
				if r := env.NewBrowser().Post(t, "/sign-out", nil, map[string]string{"Authorization": "Bearer " + l.access}); r.Status != http.StatusOK {
					t.Fatalf("sign-out: %d %s", r.Status, r.Body)
				}
				pr.expect(t, "after sign-out", "Bearer "+l.access, false)
			})
			t.Run("revoked session", func(t *testing.T) {
				l := login(t, env, "revoke")
				if err := env.Auth.Sessions().Delete(ctx, l.refresh); err != nil {
					t.Fatal(err)
				}
				pr.expect(t, "revoked", "Bearer "+l.access, false)
			})
			t.Run("banned user (sessions deleted)", func(t *testing.T) {
				if mode == helpers.StorageBothPreserve {
					// DeleteUserSessions fires no SessionRevoked (no blacklist) and the preserved row is
					// resurrected: findings A HIGH-02 / C1 and A HIGH-05, fix plan items 2.1 and 2.4 (Phase 2).
					t.Skip("revocation with PreserveSessionInDatabase is Phase 2 (items 2.1 / 2.4)")
				}
				l := login(t, env, "banned")
				if err := env.DB.Model(&models.User{}).Where("id = ?", l.user.ID).Update("banned", true).Error; err != nil {
					t.Fatal(err)
				}
				if err := env.Auth.Sessions().DeleteUserSessions(ctx, l.user.ID); err != nil {
					t.Fatal(err)
				}
				pr.expect(t, "banned", "Bearer "+l.access, false)
			})
			t.Run("logout through /logout semantics (session service)", func(t *testing.T) {
				l := login(t, env, "logout")
				if l.session == nil {
					t.Skip("no session row")
				}
				if err := atPlugin(t, env).SessionService().DeleteSession(ctx, l.session.ID); err != nil {
					t.Fatal(err)
				}
				pr.expect(t, "deleted via DeleteSession", "Bearer "+l.access, false)
			})
			if mode != helpers.StorageDBOnly {
				t.Run("blacklisted sid with a live session", func(t *testing.T) {
					l := login(t, env, "blacklist")
					if err := atPlugin(t, env).SessionService().BlacklistSession(ctx, l.session.ID); err != nil {
						t.Fatal(err)
					}
					// the session itself still exists: only the blacklist rejects the JWT
					if got, _ := env.Auth.Sessions().Get(ctx, l.refresh); got == nil {
						t.Fatal("session should still be live")
					}
					pr.expect(t, "blacklisted", "Bearer "+l.access, false)
				})
			}
			if mode == helpers.StorageDBOnly {
				t.Run("session row deleted", func(t *testing.T) {
					l := login(t, env, "rowdel")
					if err := env.DB.Where("id = ?", l.session.ID).Delete(&models.Session{}).Error; err != nil {
						t.Fatal(err)
					}
					pr.expect(t, "row deleted", "Bearer "+l.access, false)
				})
				t.Run("session expired", func(t *testing.T) {
					l := login(t, env, "expired")
					if err := env.DB.Model(&models.Session{}).Where("id = ?", l.session.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
						t.Fatal(err)
					}
					pr.expect(t, "session expired", "Bearer "+l.access, false)
				})
			}
		})
	}
}

// TestHTTPMiddleware_RejectsMalformedTokens: anything that is not a valid access JWT of a live session of the
// same user sets no claims, in both middlewares.
func TestHTTPMiddleware_RejectsMalformedTokens(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: helpers.StorageDBOnly})
	pr := newProbes(t, env)
	l := login(t, env, "malformed")
	other := login(t, env, "other")
	sid, uid := l.session.ID, l.user.ID
	access := token.CustomClaims{UserID: uid, SessionID: sid, Type: token.TypeAccess}

	for name, tc := range map[string]struct {
		header string
		want   bool
	}{
		"sanity: valid":           {"Bearer " + l.access, true},
		"sanity: re-signed valid": {"Bearer " + sign(t, env, access, time.Minute), true},
		"no header":               {"", false},
		"scheme only":             {"Bearer", false},
		"empty token":             {"Bearer    ", false},
		"basic scheme":            {"Basic " + l.access, false},
		"one segment":             {"Bearer abc", false},
		"two segments":            {"Bearer abc.def", false},
		"garbage three segments":  {"Bearer a.b.c", false},
		"four segments":           {"Bearer " + l.access + ".x", false},
		"opaque refresh token":    {"Bearer " + l.refresh, false},
		"truncated signature":     {"Bearer " + l.access[:len(l.access)-4], false},
		"wrong secret":            {"Bearer " + sign(t, env, access, time.Minute, "not-the-secret"), false},
		"expired jwt":             {"Bearer " + sign(t, env, access, -time.Minute), false},
		"refresh-typed jwt":       {"Bearer " + sign(t, env, token.CustomClaims{UserID: uid, SessionID: sid, Type: token.TypeRefresh}, time.Minute), false},
		"no sid":                  {"Bearer " + sign(t, env, token.CustomClaims{UserID: uid, Type: token.TypeAccess}, time.Minute), false},
		"unknown sid":             {"Bearer " + sign(t, env, token.CustomClaims{UserID: uid, SessionID: "no-such-session", Type: token.TypeAccess}, time.Minute), false},
		"sid of another user":     {"Bearer " + sign(t, env, token.CustomClaims{UserID: uid, SessionID: other.session.ID, Type: token.TypeAccess}, time.Minute), false},
	} {
		t.Run(name, func(t *testing.T) { pr.expect(t, name, tc.header, tc.want) })
	}
}

// TestHTTPMiddleware_ParityAcrossStorageModes asserts both middlewares give the same verdict for the same
// inputs in every storage layout (including secondary-only, where access JWTs are never accepted).
func TestHTTPMiddleware_ParityAcrossStorageModes(t *testing.T) {
	forEachStorage(t, func(t *testing.T, mode helpers.SessionStorageMode) {
		env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: mode})
		pr := newProbes(t, env)
		l := login(t, env, "parity")
		inputs := []string{"", "Bearer " + l.access, "Bearer " + l.refresh, "Bearer a.b.c"}
		check := func(stage string) {
			for _, in := range inputs {
				if h, m := pr.verdicts(t, in); h != m {
					t.Fatalf("%s: %q: HTTPMiddleware=%v Huma=%v", stage, in, h, m)
				}
			}
		}
		check("live")
		if err := env.Auth.Sessions().Delete(t.Context(), l.refresh); err != nil {
			t.Fatal(err)
		}
		check("revoked")
		if h, _ := pr.verdicts(t, "Bearer "+l.access); h {
			t.Fatal("revoked JWT accepted")
		}
	})
}

// TestHTTPMiddleware_ContextValues: an accepted JWT carries the user id, the claims synced from the live
// session and the session itself, like the Huma middleware.
func TestHTTPMiddleware_ContextValues(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Storage: helpers.StorageBoth})
	l := login(t, env, "ctx")
	var gotUser string
	var gotClaims token.CustomClaims
	h := atPlugin(t, env).HTTPMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, _ = r.Context().Value(constant.CTXUser_ID.Str()).(string)
		gotClaims, _ = r.Context().Value(constant.CtxClaims.Str()).(token.CustomClaims)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+l.access)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotUser != l.user.ID || gotClaims.SessionID != l.session.ID || gotClaims.UserID != l.user.ID {
		t.Fatalf("context user=%q claims=%+v", gotUser, gotClaims)
	}
}
