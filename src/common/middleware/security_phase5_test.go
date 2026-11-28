package middleware_test

// Phase 5.6 (audit HIGH-04): AuthenticateOptional / AuthenticateIfToken with RequireAuth.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/common/consts"
	"github.com/better-go-auth/goauth/src/common/middleware"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
	"github.com/better-go-auth/goauth/src/providers/sec-storage/memory"
	"github.com/better-go-auth/goauth/src/providers/token"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/stretchr/testify/require"
)

// recordingResolver resolves any bearer or cookie to fixed claims and counts the calls.
type recordingResolver struct {
	claims *token.CustomClaims
	calls  int
}

func (r *recordingResolver) ClaimsFromSession(context.Context, string, string) (*token.CustomClaims, error) {
	r.calls++
	return r.claims, nil
}

// claimsInjector simulates the access-token plugin: it puts verified claims in the context before the route
// middleware runs.
func claimsInjector(c token.CustomClaims) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, context.WithValue(ctx.Context(), consts.CtxClaims.Str(), c)))
	}
}

func TestAuthenticateOptional_RequireAuthMatrix(t *testing.T) {
	memStore, err := memory.NewSecondaryStorage()
	require.NoError(t, err)
	revStore := middleware.NewKeyValRevocationStore(memStore)
	require.NoError(t, memStore.Set(context.Background(), sec_storage.RevokedSessionPrefix+"sess-revoked", true, time.Hour))

	valid := &token.CustomClaims{UserID: "u1", SessionID: "sess-ok", Role: "USER"}
	revoked := &token.CustomClaims{UserID: "u2", SessionID: "sess-revoked", Role: "USER"}

	cases := []struct {
		name        string
		requireAuth bool
		ifToken     bool // use AuthenticateIfToken instead of AuthenticateOptional
		claims      *token.CustomClaims
		upstream    *token.CustomClaims // claims put in the context by an upstream (access-token) middleware
		headers     map[string]string
		want        int
	}{
		{"a.b.c bearer, nobody authenticated it, RequireAuth", true, false, valid, nil, map[string]string{"Authorization": "Bearer a.b.c"}, 401},
		{"a.b.c bearer, nobody authenticated it, RequireAuth (IfToken)", true, true, valid, nil, map[string]string{"Authorization": "Bearer a.b.c"}, 401},
		{"a.b.c bearer, RequireAuth off, passes unauthenticated", false, false, valid, nil, map[string]string{"Authorization": "Bearer a.b.c"}, 200},
		{"a.b.c bearer verified upstream, RequireAuth", true, false, valid, valid, map[string]string{"Authorization": "Bearer a.b.c"}, 200},
		{"lowercase bearer scheme works", true, false, valid, nil, map[string]string{"Authorization": "bearer tok"}, 200},
		{"BEARER scheme works", true, false, valid, nil, map[string]string{"Authorization": "BEARER tok"}, 200},
		{"Basic scheme is not a bearer", true, false, valid, nil, map[string]string{"Authorization": "Basic tok"}, 401},
		{"Token scheme is not a bearer", true, false, valid, nil, map[string]string{"Authorization": "Token tok"}, 401},
		{"non-Bearer scheme with a.b.c is not a bearer", true, false, valid, nil, map[string]string{"Authorization": "Basic a.b.c"}, 401},
		{"revoked session rejected", true, false, revoked, nil, map[string]string{"Authorization": "Bearer tok"}, 401},
		{"revoked session rejected (cookie)", true, false, revoked, nil, map[string]string{"Cookie": "better-auth.session_token=x"}, 401},
		{"revoked session rejected (IfToken)", false, true, revoked, nil, map[string]string{"Authorization": "Bearer tok"}, 401},
		{"live session accepted", true, false, valid, nil, map[string]string{"Authorization": "Bearer tok"}, 200},
		{"no credentials, RequireAuth", true, false, valid, nil, nil, 401},
		{"no credentials, RequireAuth off", false, false, valid, nil, nil, 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mdl := middleware.NewAuthMiddleware(revStore, nil)
			mdl.WithSessions(&recordingResolver{claims: c.claims})
			mux := http.NewServeMux()
			api := humago.New(mux, huma.DefaultConfig("phase5", "1.0.0"))
			opt := middleware.AuthOpt{RequireAuth: c.requireAuth}
			mw := mdl.AuthenticateOptional(opt)
			if c.ifToken {
				mw = mdl.AuthenticateIfToken(opt)
			}
			mws := huma.Middlewares{}
			if c.upstream != nil {
				mws = append(mws, claimsInjector(*c.upstream))
			}
			mws = append(mws, mw)
			huma.Register(api, huma.Operation{Method: http.MethodGet, Path: "/x", Middlewares: mws},
				func(context.Context, *struct{}) (*struct{}, error) { return &struct{}{}, nil })

			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			for k, v := range c.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			got := rec.Code
			if got/100 == 2 {
				got = 200 // the handler answers 204: any success counts
			}
			if got != c.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, c.want, rec.Body.String())
			}
		})
	}
}
