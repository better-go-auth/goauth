package jwttest

// Phase 5.4 / 5.7: the jwt plugin verifier requires exp and a non-empty sub and refuses retired keys;
// the plugin works with any ISessionManager, not only the concrete *session.Manager.

import (
	"context"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	serv_interfaces "github.com/better-go-auth/goauth/src/app/services/interfaces"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/plugins"
	jwtplugin "github.com/better-go-auth/goauth/src/plugins/jwt"
	jwtconfig "github.com/better-go-auth/goauth/src/plugins/jwt/config"
	jwtmodels "github.com/better-go-auth/goauth/src/plugins/jwt/models"
	"github.com/better-go-auth/goauth/src/plugins/jwt/repository"
	"github.com/better-go-auth/goauth/src/plugins/jwt/services"
	"github.com/better-go-auth/goauth/src/providers/cookies"
	"github.com/better-go-auth/goauth/src/providers/idgen"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

// TestJWTService_VerifyRequiresExpSubAndLiveKey: a token signed by a real key still fails without exp, with an
// empty or missing sub, or when its key is past ExpiresAt + GracePeriod.
func TestJWTService_VerifyRequiresExpSubAndLiveKey(t *testing.T) {
	cases := []struct {
		name      string
		payload   map[string]any
		keyExpiry time.Duration // how long ago the signing key's ExpiresAt was (0 = key has no expiry)
		wantOK    bool
	}{
		{"valid", map[string]any{"sub": "u1"}, 0, true},
		{"missing exp", map[string]any{"sub": "u1", "exp": nil}, 0, false},
		{"empty sub", map[string]any{"sub": ""}, 0, false},
		{"missing sub", map[string]any{}, 0, false},
		{"non-string sub", map[string]any{"sub": 7}, 0, false},
		{"key expired but inside grace period", map[string]any{"sub": "u1"}, 24 * time.Hour, true},
		{"key past grace period (retired)", map[string]any{"sub": "u1"}, 60 * 24 * time.Hour, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := setupTestDB(t)
			cfg := jwtconfig.DefaultConfig()
			svc := services.NewJWTService(cfg, testSecret, "http://localhost:8080", repository.NewGormJwksRepo(db))
			ctx := context.Background()
			tok, err := svc.SignJWT(ctx, c.payload, nil)
			if err != nil {
				t.Fatalf("SignJWT: %v", err)
			}
			if c.keyExpiry > 0 {
				past := time.Now().Add(-c.keyExpiry)
				if err := db.Model(&jwtmodels.JWK{}).Where("1 = 1").Update("expires_at", past).Error; err != nil {
					t.Fatal(err)
				}
			}
			_, err = svc.VerifyJWT(ctx, tok, "")
			if c.wantOK && err != nil {
				t.Fatalf("expected the token to verify, got %v", err)
			}
			if !c.wantOK && err == nil {
				t.Fatal("expected the token to be rejected")
			}
		})
	}
}

// wrappedSessions is an ISessionManager that is not a *session.Manager.
type wrappedSessions struct {
	serv_interfaces.ISessionManager
	token string
}

func (w wrappedSessions) Get(_ context.Context, tok string) (*dtos.SessionWithUser, error) {
	if tok != w.token {
		return nil, nil
	}
	sw := &dtos.SessionWithUser{}
	sw.User.ID = "wrapped-user"
	sw.Session.Token = tok
	sw.Session.UserID = "wrapped-user"
	return sw, nil
}

// TestJWTPlugin_WrappedSessionManagerDoesNotPanic: GET /token with a session manager that is not the concrete
// type used to hand the resolver a nil manager and panic on the first valid cookie.
func TestJWTPlugin_WrappedSessionManagerDoesNotPanic(t *testing.T) {
	db := setupTestDB(t)
	cfg := config.AuthConfig{Secret: testSecret, BaseURL: "http://localhost:8080"}
	cfg.SetDefaults()
	mux := http.NewServeMux()
	api := humago.New(mux, huma.DefaultConfig("wrapped", "1.0.0"))

	token := idgen.GenerateToken()
	p := jwtplugin.New(jwtconfig.DefaultConfig(), jwtplugin.WithDB(db))
	if err := p.Init(&plugins.InitContext{Api: api, Config: cfg, Store: gormstore.New(db), SessionManager: wrappedSessions{token: token}}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	cm := cookies.New(cfg)
	cookie := cm.Name(cookies.CookieSessionToken) + "=" + cm.Signed(token)

	for _, c := range []struct {
		name, cookie string
		want         int
	}{{"valid cookie", cookie, http.StatusOK}, {"no cookie", "", http.StatusUnauthorized}} {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/auth/token", nil)
			if c.cookie != "" {
				req.Header.Set("Cookie", c.cookie)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req) // a panic fails the test
			if rec.Code != c.want {
				t.Fatalf("want %d, got %d: %s", c.want, rec.Code, rec.Body.String())
			}
		})
	}
}
