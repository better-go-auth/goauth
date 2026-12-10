package naming_test

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	bettergoauth "github.com/better-go-auth/goauth"
	loc_conf "github.com/better-go-auth/goauth/src/config"
	coremodels "github.com/better-go-auth/goauth/src/models"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/better-go-auth/goauth/src/plugins/jwt"
	jwtconfig "github.com/better-go-auth/goauth/src/plugins/jwt/config"
	"github.com/better-go-auth/goauth/src/plugins/org"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/better-go-auth/goauth/src/plugins/passkey"
	pkconfig "github.com/better-go-auth/goauth/src/plugins/passkey/config"
	twofactor "github.com/better-go-auth/goauth/src/plugins/two-factor"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

const testSecret = "0123456789abcdef0123456789abcdef"

// dialect is one database engine the naming tests run on.
type dialect = helpers.DatabaseType

// forEachDialect runs fn once per engine (sqlite, postgres, mysql) as subtests. PostgreSQL and MySQL come from
// shared testcontainers (or TEST_POSTGRES_URL / TEST_MYSQL_URL) and are skipped under -short or without Docker.
func forEachDialect(t *testing.T, fn func(t *testing.T, d dialect)) {
	t.Helper()
	for _, d := range helpers.AllDatabaseTypes {
		t.Run(string(d), func(t *testing.T) { fn(t, d) })
	}
}

// openDB opens a private database of the engine; hostNamer is the host's NamingStrategy (nil = default).
func openDB(t *testing.T, d dialect, hostNamer schema.Namer) *gorm.DB {
	t.Helper()
	cfg := &gorm.Config{}
	if hostNamer != nil {
		cfg.NamingStrategy = hostNamer
	}
	return helpers.OpenIsolatedDB(t, d, cfg)
}

// newPlugins builds the table-owning plugins: org, jwt, two-factor and passkey.
func newPlugins(t *testing.T, db *gorm.DB) []plugin.Plugin {
	t.Helper()
	op, err := org.NewWithGorm(db, orgconfig.OrgConfig{})
	if err != nil {
		t.Fatal(err)
	}
	return []plugin.Plugin{op, jwt.New(jwtconfig.JWTConfig{}), twofactor.New(tfconfig.Config{}), passkey.New(pkconfig.PasskeyConfig{})}
}

// options builds GoAuthOptions around db with the table-owning plugins.
func options(t *testing.T, db *gorm.DB, mutate func(*loc_conf.GoAuthConfig)) bettergoauth.GoAuthOptions {
	t.Helper()
	opts := bettergoauth.GoAuthOptions{
		Store: gormstore.New(db),
		AuthConfig: loc_conf.AuthConfig{
			BaseURL: "http://localhost:8080",
			Secret:  testSecret,
			GoAuth:  loc_conf.GoAuthConfig{SendEmailAsync: loc_conf.SyncEmail()},
		},
		Plugins: newPlugins(t, db),
	}
	if mutate != nil {
		mutate(&opts.GoAuth)
	}
	return opts
}

func newAPI() (huma.API, *http.ServeMux) {
	mux := http.NewServeMux()
	return humago.New(mux, huma.DefaultConfig("naming test", "1.0.0")), mux
}

// env is a booted goauth with an HTTP front end.
type env struct {
	DB   *gorm.DB
	Auth *bettergoauth.GoAuth
	Mux  *http.ServeMux
}

// boot runs SetupGoAuth with the options and returns the environment.
func boot(t *testing.T, opts bettergoauth.GoAuthOptions) *env {
	t.Helper()
	api, mux := newAPI()
	g, err := bettergoauth.SetupGoAuth(context.Background(), api, opts)
	if err != nil {
		t.Fatalf("SetupGoAuth: %v", err)
	}
	return &env{DB: opts.Store.(*gormstore.Store).DB(), Auth: g, Mux: mux}
}

// do sends a JSON request and returns the recorded response.
func (e *env) do(t *testing.T, method, path string, body any, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Origin", "http://localhost:8080")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.Mux.ServeHTTP(rec, req)
	return rec
}

// signUpSignInSession runs sign-up, sign-in and get-session and returns the user id.
func (e *env) signUpSignInSession(t *testing.T, email string) (userID string, cookies []*http.Cookie) {
	t.Helper()
	// Step 1: sign up
	rec := e.do(t, "POST", "/api/auth/sign-up/email", map[string]any{"email": email, "password": "Passw0rd!long", "name": "Test User"}, nil)
	if rec.Code != 200 {
		t.Fatalf("sign-up: %d %s", rec.Code, rec.Body.String())
	}
	// Step 2: sign in
	rec = e.do(t, "POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "Passw0rd!long"}, nil)
	if rec.Code != 200 {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body.String())
	}
	cookies = rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("sign-in set no session cookie")
	}
	// Step 3: get the session
	rec = e.do(t, "GET", "/api/auth/get-session", nil, cookies)
	if rec.Code != 200 {
		t.Fatalf("get-session: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		User struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.User.Email != email {
		t.Fatalf("get-session body: %s (%v)", rec.Body.String(), err)
	}
	return out.User.ID, cookies
}

// mustAPI returns a throwaway huma API.
func mustAPI() huma.API {
	api, _ := newAPI()
	return api
}

// baseWith returns a core Base with an id and timestamps set.
func baseWith(id string) coremodels.Base {
	return coremodels.Base{ID: id, CreatedAt: time.Now(), UpdatedAt: time.Now()}
}
