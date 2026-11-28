package naming_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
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
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/google/uuid"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

const testSecret = "0123456789abcdef0123456789abcdef"

// openSQLite opens a private in-memory SQLite database; hostNamer is the host's NamingStrategy (nil = default).
func openSQLite(t *testing.T, hostNamer schema.Namer) *gorm.DB {
	t.Helper()
	cfg := &gorm.Config{Logger: logger.Discard}
	if hostNamer != nil {
		cfg.NamingStrategy = hostNamer
	}
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:nm_%s?mode=memory&cache=shared", uuid.NewString())), cfg)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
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
		Conn: db,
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
	return &env{DB: opts.Conn, Auth: g, Mux: mux}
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

// dumpSchema renders every table of a SQLite database (columns, indexes, foreign keys) as sorted text.
func dumpSchema(db *gorm.DB) string {
	var sb strings.Builder
	var tables []string
	db.Raw("select name from sqlite_master where type='table' and name not like 'sqlite_%'").Scan(&tables)
	sort.Strings(tables)
	for _, tb := range tables {
		var cols []struct {
			Name, Type string
			Notnull    int
		}
		db.Raw(fmt.Sprintf("select name, type, `notnull` from pragma_table_info('%s')", tb)).Scan(&cols)
		var names []string
		for _, c := range cols {
			names = append(names, fmt.Sprintf("%s %s nn=%d", c.Name, strings.ToLower(c.Type), c.Notnull))
		}
		sort.Strings(names)
		fmt.Fprintf(&sb, "T %s\n", tb)
		for _, n := range names {
			fmt.Fprintf(&sb, "  C %s\n", n)
		}
		var idx []struct {
			Name   string
			Unique int
		}
		db.Raw(fmt.Sprintf("select name, `unique` from pragma_index_list('%s')", tb)).Scan(&idx)
		var lines []string
		for _, i := range idx {
			var ic []string
			db.Raw(fmt.Sprintf("select name from pragma_index_info('%s') order by seqno", i.Name)).Scan(&ic)
			lines = append(lines, fmt.Sprintf("%s u=%d (%s)", i.Name, i.Unique, strings.Join(ic, ",")))
		}
		sort.Strings(lines)
		for _, l := range lines {
			fmt.Fprintf(&sb, "  I %s\n", l)
		}
		var fks []struct{ Table, From, To string }
		db.Raw(fmt.Sprintf("select `table`, `from`, `to` from pragma_foreign_key_list('%s')", tb)).Scan(&fks)
		var fl []string
		for _, f := range fks {
			fl = append(fl, fmt.Sprintf("%s.%s->%s.%s", tb, f.From, f.Table, f.To))
		}
		sort.Strings(fl)
		for _, l := range fl {
			fmt.Fprintf(&sb, "  F %s\n", l)
		}
	}
	return sb.String()
}

// tableNames lists the user tables of a SQLite database.
func tableNames(db *gorm.DB) []string {
	var tables []string
	db.Raw("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by name").Scan(&tables)
	return tables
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
