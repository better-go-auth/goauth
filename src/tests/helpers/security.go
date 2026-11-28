package helpers

// Security test helpers: cheap building blocks for regression tests of the security fix plan
// (_docs/bugs/2026-11-28-fix-and-implementation-plan.md). They build on compattest.Server (an in-process
// goauth on in-memory SQLite with a cookie-aware client) and add:
//   - the four session-storage layouts (DB only, secondary storage only, both, both + PreserveSessionInDatabase);
//   - users with their own cookie jar (one browser each);
//   - a user with two-factor (TOTP) enabled whose secret the test knows;
//   - an organization with an owner, an admin and a member;
//   - a fake OAuth provider (wrapping social/socialtest) wired into the social plugin.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	bettergoauth "github.com/better-go-auth/goauth"
	"github.com/better-go-auth/goauth/src/app/repository/gormauth"
	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/better-go-auth/goauth/src/plugins/admin"
	"github.com/better-go-auth/goauth/src/plugins/bearer"
	bearerconfig "github.com/better-go-auth/goauth/src/plugins/bearer/config"
	"github.com/better-go-auth/goauth/src/plugins/org"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	orgrepo "github.com/better-go-auth/goauth/src/plugins/org/repository"
	gormorg "github.com/better-go-auth/goauth/src/plugins/org/repository/gorm"
	"github.com/better-go-auth/goauth/src/plugins/social"
	socialconfig "github.com/better-go-auth/goauth/src/plugins/social/config"
	"github.com/better-go-auth/goauth/src/plugins/social/providers"
	"github.com/better-go-auth/goauth/src/plugins/social/socialtest"
	twofactor "github.com/better-go-auth/goauth/src/plugins/two-factor"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
	tfrepo "github.com/better-go-auth/goauth/src/plugins/two-factor/repository"
	tfservices "github.com/better-go-auth/goauth/src/plugins/two-factor/services"
	"github.com/better-go-auth/goauth/src/providers/idgen"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
	"github.com/better-go-auth/goauth/src/providers/sec-storage/memory"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/google/uuid"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// AuthBasePath is the default goauth route prefix.
const AuthBasePath = "/api/auth"

// SecurityTestPassword is the password every helper-created user gets.
const SecurityTestPassword = "Password123456!"

// SessionStorageMode selects where sessions live.
type SessionStorageMode string

const (
	// StorageDBOnly has no secondary storage: sessions live in the database only.
	StorageDBOnly SessionStorageMode = "db-only"
	// StorageSecondaryOnly has secondary storage and StoreSessionInDatabase=false.
	StorageSecondaryOnly SessionStorageMode = "secondary-only"
	// StorageBoth has secondary storage and StoreSessionInDatabase=true (the default when storage is set).
	StorageBoth SessionStorageMode = "db+secondary"
	// StorageBothPreserve is StorageBoth plus PreserveSessionInDatabase=true.
	StorageBothPreserve SessionStorageMode = "db+secondary+preserve"
)

// AllSessionStorageModes lists every layout, for table-driven revocation tests.
var AllSessionStorageModes = []SessionStorageMode{StorageDBOnly, StorageSecondaryOnly, StorageBoth, StorageBothPreserve}

// SecurityEnvOptions configures NewSecurityEnv. The zero value is StorageBoth with only the default
// access-token plugin.
type SecurityEnvOptions struct {
	// Storage is the session layout ("" = StorageBoth).
	Storage SessionStorageMode
	// TwoFactor, when non-nil, registers the two-factor plugin with this config.
	TwoFactor *tfconfig.Config
	// TwoFactorRepo, when set, wraps the two-factor plugin's GORM repository (e.g. to inject failures).
	TwoFactorRepo func(tfrepo.ITwoFactorRepo) tfrepo.ITwoFactorRepo
	// Org, when non-nil, registers the org plugin (and the bearer plugin) with this config.
	Org *orgconfig.OrgConfig
	// OrgRepos, when set, wraps the org plugin's GORM repositories (e.g. to inject failures).
	OrgRepos func(orgrepo.OrgRepositories) orgrepo.OrgRepositories
	// OAuth, when non-nil, registers the social plugin with OAuth as provider "fake".
	OAuth *FakeOAuth
	// Social mutates the social plugin config (only used with OAuth).
	Social func(*socialconfig.SocialConfig)
	// Admin, when true, registers the admin plugin (on the env's database) with AdminOptions.
	Admin        bool
	AdminOptions []admin.Option
	// Plugins are extra plugins.
	Plugins []plugin.Plugin
	// Repos, when set, wraps the core GORM repositories (e.g. with a VerificationReadBarrier).
	Repos func(repo_interfaces.IAuthRepos) repo_interfaces.IAuthRepos
	// Config mutates the core AuthConfig after the storage layout is applied.
	Config func(*config.AuthConfig)
}

// SecurityEnv is one goauth server for security tests.
type SecurityEnv struct {
	*compattest.Server
	// Storage is the session layout this env runs with.
	Storage SessionStorageMode
	// SecondaryStorage is the in-memory store (nil for StorageDBOnly).
	SecondaryStorage sec_storage.SecondaryStorage
	// TwoFactorPlugin, OrgPlugin and OAuth are set when the matching option was given.
	TwoFactorPlugin *twofactor.Plugin
	OrgPlugin       *org.OrgPlugin
	AdminPlugin     *admin.Plugin
	OAuth           *FakeOAuth
}

// NewSecurityEnv starts a goauth server configured by opts; it is closed on test cleanup.
func NewSecurityEnv(t testing.TB, opts SecurityEnvOptions) *SecurityEnv {
	t.Helper()
	if opts.Storage == "" {
		opts.Storage = StorageBoth
	}
	env := &SecurityEnv{Storage: opts.Storage, OAuth: opts.OAuth}

	// Step 1: our own SQLite database, so plugins built with a *gorm.DB (org) share it with core
	db := newSQLiteDB(t)
	srvOpts := []compattest.Option{compattest.WithDB(db)}

	// Step 2: the session storage layout
	switch opts.Storage {
	case StorageDBOnly:
		srvOpts = append(srvOpts, compattest.WithoutSecondaryStorage())
	case StorageSecondaryOnly, StorageBoth, StorageBothPreserve:
		store, err := memory.NewSecondaryStorage()
		if err != nil {
			t.Fatalf("helpers: secondary storage: %v", err)
		}
		env.SecondaryStorage = store
		srvOpts = append(srvOpts, compattest.Option(func(o *bettergoauth.GoAuthOptions) { o.SecondaryStorage = store }))
	default:
		t.Fatalf("helpers: unknown storage mode %q", opts.Storage)
	}

	// Step 3: optional plugins
	if opts.TwoFactor != nil {
		var tfOpts []twofactor.Option
		if opts.TwoFactorRepo != nil {
			tfOpts = append(tfOpts, twofactor.WithRepo(opts.TwoFactorRepo(tfrepo.NewGormRepo(db))))
		}
		env.TwoFactorPlugin = twofactor.New(*opts.TwoFactor, tfOpts...)
		srvOpts = append(srvOpts, compattest.WithPlugin(env.TwoFactorPlugin))
	}
	if opts.Org != nil {
		repos := gormorg.NewOrgRepos(db)
		if opts.OrgRepos != nil {
			repos = opts.OrgRepos(repos)
		}
		orgPlugin, err := org.New(org.OrgOptions{Repo: repos, Config: *opts.Org})
		if err != nil {
			t.Fatalf("helpers: org plugin: %v", err)
		}
		env.OrgPlugin = orgPlugin
		srvOpts = append(srvOpts, compattest.WithPlugin(bearer.New(bearerconfig.DefaultConfig())), compattest.WithPlugin(orgPlugin))
	}
	if opts.OAuth != nil {
		cfg := socialconfig.SocialConfig{Providers: []providers.Provider{opts.OAuth.SocialProvider()}}
		if opts.Social != nil {
			opts.Social(&cfg)
		}
		srvOpts = append(srvOpts, compattest.WithPlugin(social.New(cfg)))
	}
	if opts.Admin {
		adminPlugin, err := admin.NewWithGorm(db, opts.AdminOptions...)
		if err != nil {
			t.Fatalf("helpers: admin plugin: %v", err)
		}
		env.AdminPlugin = adminPlugin
		srvOpts = append(srvOpts, compattest.WithPlugin(adminPlugin))
	}
	for _, p := range opts.Plugins {
		srvOpts = append(srvOpts, compattest.WithPlugin(p))
	}
	if opts.Repos != nil {
		repos := opts.Repos(gormauth.NewAuthRepos(db))
		srvOpts = append(srvOpts, compattest.Option(func(o *bettergoauth.GoAuthOptions) { o.Repositories = repos }))
	}

	// Step 4: core config (base URL, trusted origins, storage flags, then the caller's mutation)
	srvOpts = append(srvOpts, compattest.WithConfig(func(c *config.AuthConfig) {
		c.BaseURL = "http://localhost:3000"
		c.TrustedOrigins = append(c.TrustedOrigins, "http://127.0.0.1:*", "http://localhost:*")
		switch opts.Storage {
		case StorageSecondaryOnly:
			config.WithStoreInDatabase(&c.Session, false)
		case StorageBoth:
			config.WithStoreInDatabase(&c.Session, true)
		case StorageBothPreserve:
			config.WithStoreInDatabase(&c.Session, true)
			c.Session.PreserveSessionInDatabase = true
		}
		if opts.Config != nil {
			opts.Config(c)
		}
	}))

	// Step 5: start the server and point the fake provider's redirects at it
	env.Server = compattest.NewServer(t, srvOpts...)
	if opts.OAuth != nil {
		opts.OAuth.SetRedirectBase(env.URL)
	}
	return env
}

// RunForEachSessionStorage runs fn once per SessionStorageMode, each in its own subtest and server.
func RunForEachSessionStorage(t *testing.T, opts SecurityEnvOptions, fn func(t *testing.T, env *SecurityEnv)) {
	t.Helper()
	for _, mode := range AllSessionStorageModes {
		t.Run(string(mode), func(t *testing.T) {
			o := opts
			o.Storage = mode
			fn(t, NewSecurityEnv(t, o))
		})
	}
}

// newSQLiteDB opens a private shared-cache in-memory SQLite database (one connection, like compattest).
func newSQLiteDB(t testing.TB) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:security_%s?mode=memory&cache=shared", uuid.NewString())),
		&gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("helpers: open sqlite: %v", err)
	}
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	return db
}

// RunConcurrently starts n goroutines that all wait on one barrier and then call fn(i) at the same time;
// it returns when every call has finished. fn should record results and leave the assertions to the caller.
func RunConcurrently(n int, fn func(i int)) {
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer done.Done()
			// Step 1: report ready and wait for the barrier
			ready.Done()
			<-start
			// Step 2: run together
			fn(i)
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()
}

// VerificationReadBarrier wraps the core repositories so that the first N FindVerificationValue calls for
// one identifier wait for each other (up to 5s) before reading. Concurrent requests then all read the same
// verification row before any of them acts on it, which makes check-then-consume races deterministic.
type VerificationReadBarrier struct {
	repo_interfaces.IAuthRepos

	mu         sync.Mutex
	identifier string
	n, arrived int
	release    chan struct{}
}

// Arm makes the next n reads of identifier meet at the barrier.
func (b *VerificationReadBarrier) Arm(identifier string, n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.identifier, b.n, b.arrived, b.release = identifier, n, 0, make(chan struct{})
}

// FindVerificationValue waits at the barrier (when armed for identifier) and then reads.
func (b *VerificationReadBarrier) FindVerificationValue(ctx context.Context, identifier string) (*models.Verification, error) {
	// Step 1: count this arrival; the last one releases everybody
	b.mu.Lock()
	var wait chan struct{}
	if b.release != nil && identifier == b.identifier && b.arrived < b.n {
		b.arrived++
		wait = b.release
		if b.arrived == b.n {
			close(b.release)
		}
	}
	b.mu.Unlock()
	// Step 2: wait for the others (bounded, so a request that never comes can't hang the test)
	if wait != nil {
		select {
		case <-wait:
		case <-time.After(5 * time.Second):
		}
	}
	// Step 3: the real read
	return b.IAuthRepos.FindVerificationValue(ctx, identifier)
}

// UniqueEmail returns label-<random>@example.com.
func UniqueEmail(label string) string {
	return fmt.Sprintf("%s-%s@example.com", label, strings.ToLower(idgen.RandomString(10)))
}

// ─── Users with their own browser ────────────────────────────────────────────

// TestUser is one user with its own cookie jar (a separate browser).
type TestUser struct {
	ID       string
	Email    string
	Password string
	// Token is the session token from the last sign-up / sign-in response (raw, unsigned).
	Token  string
	Jar    *cookiejar.Jar
	Client *http.Client
	env    *SecurityEnv
}

// NewBrowser returns a TestUser shell (no account) with an empty cookie jar.
func (e *SecurityEnv) NewBrowser() *TestUser {
	jar, _ := cookiejar.New(nil)
	return &TestUser{
		Jar:    jar,
		Client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		env:    e,
	}
}

// SignUp creates a user (email/password) in a new browser; its session cookie stays in the jar.
func (e *SecurityEnv) SignUp(t testing.TB, email string) *TestUser {
	t.Helper()
	// Step 1: a fresh browser
	u := e.NewBrowser()
	u.Email, u.Password = email, SecurityTestPassword
	// Step 2: POST /sign-up/email
	r := u.Post(t, "/sign-up/email", map[string]any{"email": email, "password": u.Password, "name": "Test User"})
	if r.Status != http.StatusOK {
		t.Fatalf("helpers: sign-up %s: %d %s", email, r.Status, r.Body)
	}
	// Step 3: remember the user id and session token
	var body struct {
		Token string `json:"token"`
		User  struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	r.JSON(t, &body)
	u.ID, u.Token = body.User.ID, body.Token
	return u
}

// Do sends a request from this user's browser; path is relative to AuthBasePath unless it starts with it.
func (u *TestUser) Do(t testing.TB, method, path string, body any, headers ...map[string]string) *compattest.Response {
	t.Helper()
	if !strings.HasPrefix(path, AuthBasePath) {
		path = AuthBasePath + path
	}
	srv := *u.env.Server
	srv.Client = u.Client
	return srv.Do(t, method, path, body, headers...)
}

// Get sends GET path from this user's browser.
func (u *TestUser) Get(t testing.TB, path string, headers ...map[string]string) *compattest.Response {
	t.Helper()
	return u.Do(t, http.MethodGet, path, nil, headers...)
}

// Post sends POST path with a JSON body from this user's browser.
func (u *TestUser) Post(t testing.TB, path string, body any, headers ...map[string]string) *compattest.Response {
	t.Helper()
	if body == nil {
		body = map[string]any{}
	}
	return u.Do(t, http.MethodPost, path, body, headers...)
}

// SignIn posts /sign-in/email with the user's credentials (plus extra fields) and returns the response.
// On a plain success it updates Token.
func (u *TestUser) SignIn(t testing.TB, extra ...map[string]any) *compattest.Response {
	t.Helper()
	body := map[string]any{"email": u.Email, "password": u.Password}
	for _, m := range extra {
		for k, v := range m {
			body[k] = v
		}
	}
	r := u.Post(t, "/sign-in/email", body)
	var out struct {
		Token string `json:"token"`
	}
	if r.Status == http.StatusOK && json.Unmarshal(r.Body, &out) == nil && out.Token != "" {
		u.Token = out.Token
	}
	return r
}

// SignOut posts /sign-out and fails the test unless it returns 200.
func (u *TestUser) SignOut(t testing.TB) {
	t.Helper()
	if r := u.Post(t, "/sign-out", nil); r.Status != http.StatusOK {
		t.Fatalf("helpers: sign-out: %d %s", r.Status, r.Body)
	}
}

// HasSession reports whether GET /get-session returns a session for this browser.
func (u *TestUser) HasSession(t testing.TB) bool {
	t.Helper()
	r := u.Get(t, "/get-session")
	if r.Status != http.StatusOK {
		return false
	}
	return strings.TrimSpace(string(r.Body)) != "null"
}

// Cookie returns the value of the jar's "better-auth.<name>" cookie, or "".
func (u *TestUser) Cookie(name string) string {
	base, _ := url.Parse(u.env.URL)
	for _, c := range u.Jar.Cookies(base) {
		if c.Name == "better-auth."+name {
			return c.Value
		}
	}
	return ""
}

// CreateAdmin signs up a user, gives it the "admin" role in the database and signs it in again in a fresh
// browser, so its session carries the role. The env must have SecurityEnvOptions.Admin.
func (e *SecurityEnv) CreateAdmin(t testing.TB, email string) *TestUser {
	t.Helper()
	if e.AdminPlugin == nil {
		t.Fatal("helpers: CreateAdmin needs SecurityEnvOptions.Admin")
	}
	// Step 1: a normal user
	u := e.SignUp(t, email)
	// Step 2: promote it in the database
	if err := e.DB.Model(&models.User{}).Where(&models.User{Base: models.Base{ID: u.ID}}, "ID").Update("Role", "admin").Error; err != nil {
		t.Fatalf("helpers: promote admin: %v", err)
	}
	// Step 3: a fresh browser and session that sees the new role
	adminUser := e.NewBrowser()
	adminUser.ID, adminUser.Email, adminUser.Password = u.ID, u.Email, u.Password
	if r := adminUser.SignIn(t); r.Status != http.StatusOK {
		t.Fatalf("helpers: admin sign-in: %d %s", r.Status, r.Body)
	}
	return adminUser
}

// SignInNewBrowser signs u in again from a new browser (a second device) and returns that browser.
func (u *TestUser) SignInNewBrowser(t testing.TB) *TestUser {
	t.Helper()
	b := u.env.NewBrowser()
	b.ID, b.Email, b.Password = u.ID, u.Email, u.Password
	if r := b.SignIn(t); r.Status != http.StatusOK {
		t.Fatalf("helpers: sign-in from a second browser: %d %s", r.Status, r.Body)
	}
	return b
}

// CookieHeader returns the jar's better-auth cookies (session_token, session_data, dont_remember) as one
// Cookie header value, e.g. to replay a browser's credentials after it was signed out.
func (u *TestUser) CookieHeader(names ...string) string {
	if len(names) == 0 {
		names = []string{"session_token", "session_data", "dont_remember"}
	}
	var parts []string
	for _, n := range names {
		if v := u.Cookie(n); v != "" {
			parts = append(parts, "better-auth."+n+"="+v)
		}
	}
	return strings.Join(parts, "; ")
}

// DBSessionCount returns how many session rows the database holds for userID.
func (e *SecurityEnv) DBSessionCount(t testing.TB, userID string) int64 {
	t.Helper()
	var n int64
	if err := e.DB.Model(&models.Session{}).Where(&models.Session{UserID: userID}, "UserID").Count(&n).Error; err != nil {
		t.Fatalf("helpers: count sessions: %v", err)
	}
	return n
}

// ─── Two-factor user ─────────────────────────────────────────────────────────

// TwoFactorUser is a TestUser with TOTP enabled and verified; Secret generates valid codes.
type TwoFactorUser struct {
	*TestUser
	Secret      string
	BackupCodes []string
}

// TOTP returns the current TOTP code for the user's secret.
func (u *TwoFactorUser) TOTP() string {
	return tfservices.TOTP(u.Secret, time.Now(), 30*time.Second, 6)
}

// CreateTwoFactorUser signs up a user, enables and verifies TOTP, then signs out (so the next sign-in
// gets a two-factor challenge). The env must have been created with SecurityEnvOptions.TwoFactor.
func (e *SecurityEnv) CreateTwoFactorUser(t testing.TB, email string) *TwoFactorUser {
	t.Helper()
	if e.TwoFactorPlugin == nil {
		t.Fatal("helpers: CreateTwoFactorUser needs SecurityEnvOptions.TwoFactor")
	}
	// Step 1: sign up (the session stays in the jar)
	u := e.SignUp(t, email)
	// Step 2: enable two-factor and read the secret from the TOTP URI
	r := u.Post(t, "/two-factor/enable", map[string]any{"password": u.Password})
	if r.Status != http.StatusOK {
		t.Fatalf("helpers: two-factor/enable: %d %s", r.Status, r.Body)
	}
	var en struct {
		TotpURI     string   `json:"totpURI"`
		BackupCodes []string `json:"backupCodes"`
	}
	r.JSON(t, &en)
	secret, err := tfservices.ParseTOTPURI(en.TotpURI)
	if err != nil {
		t.Fatalf("helpers: parse totp uri %q: %v", en.TotpURI, err)
	}
	tf := &TwoFactorUser{TestUser: u, Secret: secret, BackupCodes: en.BackupCodes}
	// Step 3: verify a TOTP code, which turns twoFactorEnabled on
	if r := u.Post(t, "/two-factor/verify-totp", map[string]any{"code": tf.TOTP()}); r.Status != http.StatusOK {
		t.Fatalf("helpers: two-factor/verify-totp: %d %s", r.Status, r.Body)
	}
	// Step 4: sign out so the test starts from a signed-out browser
	u.SignOut(t)
	u.Token = ""
	return tf
}

// ─── Organization with roles ─────────────────────────────────────────────────

// OrgFixture is an organization with one owner, one admin and one member, each in its own browser.
type OrgFixture struct {
	ID     string
	Slug   string
	Owner  *TestUser
	Admin  *TestUser
	Member *TestUser
	// MemberIDs maps user id to member row id.
	MemberIDs map[string]string
}

// CreateOrgWithRoles signs up three users, creates an organization as the owner and adds the others
// as "admin" and "member" through invite + accept. The env must have SecurityEnvOptions.Org.
func (e *SecurityEnv) CreateOrgWithRoles(t testing.TB, label string) *OrgFixture {
	t.Helper()
	if e.OrgPlugin == nil {
		t.Fatal("helpers: CreateOrgWithRoles needs SecurityEnvOptions.Org")
	}
	// Step 1: the three users
	f := &OrgFixture{
		Owner:     e.SignUp(t, UniqueEmail(label+"-owner")),
		Admin:     e.SignUp(t, UniqueEmail(label+"-admin")),
		Member:    e.SignUp(t, UniqueEmail(label+"-member")),
		MemberIDs: map[string]string{},
	}
	// Step 2: the owner creates the organization
	f.Slug = strings.ToLower(label + "-" + idgen.RandomString(8))
	r := f.Owner.Post(t, "/organization/create", map[string]any{"name": label + " org", "slug": f.Slug})
	if r.Status != http.StatusOK && r.Status != http.StatusCreated {
		t.Fatalf("helpers: organization/create: %d %s", r.Status, r.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	r.JSON(t, &created)
	f.ID = created.ID
	// Step 3: invite and accept for the admin and the member
	for _, m := range []struct {
		user *TestUser
		role string
	}{{f.Admin, "admin"}, {f.Member, "member"}} {
		r := f.Owner.Post(t, "/organization/invite-member", map[string]any{"organizationId": f.ID, "email": m.user.Email, "role": m.role})
		if r.Status != http.StatusOK && r.Status != http.StatusCreated {
			t.Fatalf("helpers: invite %s: %d %s", m.role, r.Status, r.Body)
		}
		var inv struct {
			ID string `json:"id"`
		}
		r.JSON(t, &inv)
		if r := m.user.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": inv.ID}); r.Status != http.StatusOK {
			t.Fatalf("helpers: accept %s: %d %s", m.role, r.Status, r.Body)
		}
	}
	// Step 4: record each user's member row id
	for _, u := range []*TestUser{f.Owner, f.Admin, f.Member} {
		mem, err := e.OrgPlugin.Service().GetMember(t.Context(), f.ID, u.ID)
		if err != nil || mem == nil {
			t.Fatalf("helpers: member row for %s: %v", u.Email, err)
		}
		f.MemberIDs[u.ID] = mem.ID
	}
	return f
}

// ─── Fake OAuth provider ─────────────────────────────────────────────────────

// FakeOAuthProviderID is the social provider id FakeOAuth registers as.
const FakeOAuthProviderID = "fake"

// FakeOAuth wraps socialtest.Provider (an in-process OIDC provider) for use as social provider "fake".
type FakeOAuth struct {
	*socialtest.Provider
	noRedirect *http.Client
}

// NewFakeOAuth starts a fake OAuth provider; it is closed on test cleanup.
func NewFakeOAuth(t testing.TB) *FakeOAuth {
	t.Helper()
	p := socialtest.New("fake-client-id", "fake-client-secret")
	t.Cleanup(p.Close)
	return &FakeOAuth{
		Provider:   p,
		noRedirect: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// SocialProvider returns the generic social provider "fake" pointed at this fake's endpoints.
func (f *FakeOAuth) SocialProvider() providers.Provider {
	return providers.Generic(providers.GenericOptions{
		ProviderID: FakeOAuthProviderID,
		Issuer:     f.Issuer,
		ProviderOptions: providers.ProviderOptions{
			ClientID:              f.ClientID,
			ClientSecret:          f.ClientSecret,
			AuthorizationEndpoint: f.AuthorizationEndpoint(),
			TokenEndpoint:         f.TokenEndpoint(),
			UserInfoEndpoint:      f.UserInfoEndpoint(),
			JWKSEndpoint:          f.JWKSEndpoint(),
		},
	})
}

// StartSocialFlow posts /sign-in/social (provider "fake", disableRedirect) from u's browser and returns
// the authorization URL. body may add fields such as callbackURL or additionalData.
func (e *SecurityEnv) StartSocialFlow(t testing.TB, u *TestUser, body map[string]any) string {
	t.Helper()
	// Step 1: build the body
	b := map[string]any{"provider": FakeOAuthProviderID}
	for k, v := range body {
		b[k] = v
	}
	b["disableRedirect"] = true
	// Step 2: send it and read the URL
	r := u.Post(t, "/sign-in/social", b)
	if r.Status != http.StatusOK {
		t.Fatalf("helpers: sign-in/social: %d %s", r.Status, r.Body)
	}
	var out struct {
		URL string `json:"url"`
	}
	r.JSON(t, &out)
	if out.URL == "" {
		t.Fatalf("helpers: sign-in/social returned no url: %s", r.Body)
	}
	return out.URL
}

// Authorize visits authURL at the fake provider and returns the callback path (+query) on the server.
func (e *SecurityEnv) Authorize(t testing.TB, authURL string) string {
	t.Helper()
	if e.OAuth == nil {
		t.Fatal("helpers: Authorize needs SecurityEnvOptions.OAuth")
	}
	resp, err := e.OAuth.noRedirect.Get(authURL)
	if err != nil {
		t.Fatalf("helpers: authorize: %v", err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, e.URL) {
		t.Fatalf("helpers: authorize: status %d, location %q", resp.StatusCode, loc)
	}
	return strings.TrimPrefix(loc, e.URL)
}

// SocialSignIn runs sign-in/social → authorize → callback from u's browser and returns the callback
// response (normally a 302 with the session cookie, which lands in u's jar).
func (e *SecurityEnv) SocialSignIn(t testing.TB, u *TestUser, body map[string]any) *compattest.Response {
	t.Helper()
	cb := e.Authorize(t, e.StartSocialFlow(t, u, body))
	return u.Get(t, cb)
}
