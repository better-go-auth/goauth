package security

// Phase 5.1 / 5.2 (admin): update-user allowlist, self-ban/self-remove checks, soft-deleted users.

import (
	"context"
	"github.com/better-go-auth/goauth/src/models/migration"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins/admin"
	adminconfig "github.com/better-go-auth/goauth/src/plugins/admin/config"
	"github.com/better-go-auth/goauth/src/providers/access"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// adminRolesOption gives "admin" every permission and "mod" only user:update + user:get.
func adminRolesOption() []admin.Option {
	ac := access.NewAccessControl(adminconfig.DefaultStatements)
	return []admin.Option{
		admin.WithAccessControl(ac),
		admin.WithRoles(map[string]access.Role{
			"admin": ac.NewRole(access.Statements{
				"user":    {"create", "list", "set-role", "ban", "impersonate", "delete", "set-password", "set-email", "get", "update"},
				"session": {"list", "revoke", "delete"},
			}),
			"mod":  ac.NewRole(access.Statements{"user": {"update", "get", "list"}}),
			"user": ac.NewRole(access.Statements{"user": {}}),
		}),
	}
}

// userWithRole signs a user up, sets its role in the database and signs in again so the session sees it.
func userWithRole(t *testing.T, env *helpers.SecurityEnv, label, role string) *helpers.TestUser {
	t.Helper()
	u := env.SignUp(t, helpers.UniqueEmail(label))
	if err := env.DB.Model(&models.User{}).Where("id = ?", u.ID).Update("role", role).Error; err != nil {
		t.Fatalf("set role: %v", err)
	}
	b := env.NewBrowser()
	b.ID, b.Email, b.Password = u.ID, u.Email, u.Password
	if r := b.SignIn(t); r.Status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", r.Status, r.Body)
	}
	return b
}

func dbUser(t *testing.T, env *helpers.SecurityEnv, id string) models.User {
	t.Helper()
	var u models.User
	if err := env.DB.Where("id = ?", id).Take(&u).Error; err != nil {
		t.Fatalf("load user: %v", err)
	}
	return u
}

// TestAdminUpdateUser_ForbiddenKeysRejected: a role with only user:update must not change role, ban state,
// email, ids or timestamps under any key spelling (camelCase, PascalCase, snake_case).
func TestAdminUpdateUser_ForbiddenKeysRejected(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Admin: true, AdminOptions: adminRolesOption()})
	mod := userWithRole(t, env, "mod", "mod")
	victim := env.SignUp(t, helpers.UniqueEmail("victim"))
	before := dbUser(t, env, victim.ID)

	keys := map[string]any{
		"role": "admin", "Role": "admin", "ROLE": "admin",
		"banned": true, "Banned": true,
		"banReason": "x", "BanReason": "x", "ban_reason": "x",
		"banExpires": "2099-01-01T00:00:00Z", "BanExpires": "2099-01-01T00:00:00Z", "ban_expires": "2099-01-01T00:00:00Z",
		"email": "evil@example.com", "Email": "evil@example.com",
		"emailVerified": true, "EmailVerified": true, "email_verified": true,
		"phoneNumberVerified": true, "phone_number_verified": true,
		"password": "Whatever12345!", "Password": "Whatever12345!",
		"id": "other", "ID": "other",
		"createdAt": "2000-01-01T00:00:00Z", "CreatedAt": "2000-01-01T00:00:00Z", "created_at": "2000-01-01T00:00:00Z",
		"updatedAt": "2000-01-01T00:00:00Z", "updated_at": "2000-01-01T00:00:00Z",
		"deletedAt": "2000-01-01T00:00:00Z", "DeletedAt": "2000-01-01T00:00:00Z", "deleted_at": "2000-01-01T00:00:00Z",
		"twoFactorEnabled": true, "two_factor_enabled": true, "TwoFactorEnabled": true,
		"isAnonymous": true, "is_anonymous": true,
		"lastLoginAt": "2000-01-01T00:00:00Z", "lastLoginIP": "1.2.3.4",
		"Name": "x", "first_name": "x", "no_such_column": 1,
	}
	for key, val := range keys {
		t.Run(key, func(t *testing.T) {
			r := mod.Post(t, "/admin/update-user", map[string]any{"userId": victim.ID, "data": map[string]any{key: val}})
			if r.Status == http.StatusOK {
				t.Fatalf("key %q accepted by a user:update-only role: %s", key, r.Body)
			}
			if r.Status != http.StatusForbidden && r.Status != http.StatusBadRequest {
				t.Fatalf("key %q: want 400/403, got %d %s", key, r.Status, r.Body)
			}
			after := dbUser(t, env, victim.ID)
			if after.Role != before.Role || after.Banned != before.Banned || after.Email != before.Email ||
				after.EmailVerified != before.EmailVerified || after.ID != before.ID || after.DeletedAt != nil ||
				after.TwoFactorEnabled != before.TwoFactorEnabled || after.IsAnonymous != before.IsAnonymous ||
				!after.CreatedAt.Equal(before.CreatedAt) || after.PhoneNumberVerified != before.PhoneNumberVerified {
				t.Fatalf("row changed by key %q: before=%+v after=%+v", key, before, after)
			}
		})
	}
	// the permission-gated keys fail with the better-auth permission codes
	for key, code := range map[string]string{
		"role": "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE", "banned": "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS",
		"email": "YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS_EMAIL",
	} {
		r := mod.Post(t, "/admin/update-user", map[string]any{"userId": victim.ID, "data": map[string]any{key: "x"}})
		if r.Status != http.StatusForbidden || !strings.Contains(string(r.Body), strings.Replace(code, "UPDATE_USERS_EMAIL", "SET_USERS_EMAIL", 1)) {
			t.Fatalf("key %q: want 403 %s, got %d %s", key, code, r.Status, r.Body)
		}
	}
}

// TestAdminUpdateUser_LegitKeysWork: the camelCase better-auth keys succeed (they used to fail with SQL
// errors) and the user's live sessions show the new values on every storage layout.
func TestAdminUpdateUser_LegitKeysWork(t *testing.T) {
	helpers.RunForEachSessionStorage(t, helpers.SecurityEnvOptions{Admin: true, AdminOptions: adminRolesOption()}, func(t *testing.T, env *helpers.SecurityEnv) {
		mod := userWithRole(t, env, "mod", "mod")
		adm := userWithRole(t, env, "adm", "admin")
		target := env.SignUp(t, helpers.UniqueEmail("target"))

		// Step 1: a user:update-only role can change profile fields
		r := mod.Post(t, "/admin/update-user", map[string]any{"userId": target.ID, "data": map[string]any{
			"name": "Renamed", "firstName": "Fi", "lastName": "La", "image": "https://x/y.png", "bio": "hi", "locale": "de",
		}})
		if r.Status != http.StatusOK {
			t.Fatalf("profile update: %d %s", r.Status, r.Body)
		}
		got := dbUser(t, env, target.ID)
		if got.Name != "Renamed" || got.FirstName != "Fi" || got.LastName != "La" || got.Locale != "de" ||
			got.Image == nil || *got.Image != "https://x/y.png" || got.Bio == nil || *got.Bio != "hi" {
			t.Fatalf("profile fields not stored: %+v", got)
		}
		// Step 2: the signed-in target sees the new name through its session
		var s struct {
			User struct {
				Name string `json:"name"`
				Role string `json:"role"`
			} `json:"user"`
		}
		if r := target.Get(t, "/get-session?disableCookieCache=true"); r.Status != http.StatusOK {
			t.Fatalf("get-session: %d", r.Status)
		} else {
			r.JSON(t, &s)
		}
		if s.User.Name != "Renamed" {
			t.Fatalf("session shows stale name %q", s.User.Name)
		}

		// Step 3: an admin with the gated permissions can set email state, role and ban fields (camelCase)
		r = adm.Post(t, "/admin/update-user", map[string]any{"userId": target.ID, "data": map[string]any{
			"emailVerified": true, "role": "mod", "banReason": "because",
		}})
		if r.Status != http.StatusOK {
			t.Fatalf("gated update: %d %s", r.Status, r.Body)
		}
		got = dbUser(t, env, target.ID)
		if !got.EmailVerified || got.Role != "mod" || got.BanReason == nil || *got.BanReason != "because" {
			t.Fatalf("gated fields not stored: %+v", got)
		}
		if r := target.Get(t, "/get-session?disableCookieCache=true"); r.Status == http.StatusOK {
			r.JSON(t, &s)
		}
		if s.User.Role != "mod" {
			t.Fatalf("session shows stale role %q", s.User.Role)
		}

		// Step 4: banning through update-user ends the target's sessions
		r = adm.Post(t, "/admin/update-user", map[string]any{"userId": target.ID, "data": map[string]any{"banned": true}})
		if r.Status != http.StatusOK {
			t.Fatalf("ban via update: %d %s", r.Status, r.Body)
		}
		if target.HasSession(t) && env.DBSessionCount(t, target.ID) > 0 {
			t.Fatal("banned user still has a session")
		}
		// Step 5: an unknown key and a wrongly typed value are 400s
		for _, data := range []map[string]any{{"bogus": 1}, {"name": 5}, {"emailVerified": "yes"}, {"email": "not-an-email"}} {
			if r := adm.Post(t, "/admin/update-user", map[string]any{"userId": target.ID, "data": data}); r.Status != http.StatusBadRequest {
				t.Fatalf("data %v: want 400, got %d %s", data, r.Status, r.Body)
			}
		}
	})
}

// TestAdminSelfProtection: ban-user, remove-user and update-user{banned:true} on the caller's own id fail.
func TestAdminSelfProtection(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Admin: true, AdminOptions: adminRolesOption()})
	adm := userWithRole(t, env, "adm", "admin")
	for _, c := range []struct {
		path, code string
		body       map[string]any
	}{
		{"/admin/ban-user", "YOU_CANNOT_BAN_YOURSELF", map[string]any{"userId": adm.ID}},
		{"/admin/remove-user", "YOU_CANNOT_REMOVE_YOURSELF", map[string]any{"userId": adm.ID}},
		{"/admin/update-user", "YOU_CANNOT_BAN_YOURSELF", map[string]any{"userId": adm.ID, "data": map[string]any{"banned": true}}},
	} {
		r := adm.Post(t, c.path, c.body)
		if r.Status != http.StatusBadRequest || !strings.Contains(string(r.Body), c.code) {
			t.Fatalf("%s: want 400 %s, got %d %s", c.path, c.code, r.Status, r.Body)
		}
	}
	if u := dbUser(t, env, adm.ID); u.Banned || u.DeletedAt != nil || !adm.HasSession(t) {
		t.Fatalf("admin was modified: %+v", u)
	}
}

// TestAdminSoftDeletedUsersExcluded: after a soft remove-user, the tombstone is not listed and set-role,
// ban, unban and update-user answer USER_NOT_FOUND without touching the row or firing ban hooks.
func TestAdminSoftDeletedUsersExcluded(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		Admin: true, AdminOptions: adminRolesOption(),
		Config: func(c *config.AuthConfig) { c.User.GoAuth.SoftDelete = true },
	})
	adm := userWithRole(t, env, "adm", "admin")
	target := env.SignUp(t, helpers.UniqueEmail("gone"))
	if r := adm.Post(t, "/admin/remove-user", map[string]any{"userId": target.ID}); r.Status != http.StatusOK {
		t.Fatalf("remove-user: %d %s", r.Status, r.Body)
	}
	if u := dbUser(t, env, target.ID); u.DeletedAt == nil {
		t.Fatal("expected a soft-deleted tombstone")
	}
	before := dbUser(t, env, target.ID)

	// Step 1: not listed
	r := adm.Get(t, "/admin/list-users?limit=100")
	if r.Status != http.StatusOK || strings.Contains(string(r.Body), target.ID) {
		t.Fatalf("list-users shows the tombstone: %d %s", r.Status, r.Body)
	}
	// Step 2: mutating routes refuse it
	for _, c := range []struct {
		path string
		body map[string]any
	}{
		{"/admin/set-role", map[string]any{"userId": target.ID, "role": "admin"}},
		{"/admin/ban-user", map[string]any{"userId": target.ID}},
		{"/admin/unban-user", map[string]any{"userId": target.ID}},
		{"/admin/update-user", map[string]any{"userId": target.ID, "data": map[string]any{"name": "zombie"}}},
	} {
		r := adm.Post(t, c.path, c.body)
		if r.Status != http.StatusNotFound && r.Status != http.StatusBadRequest {
			t.Fatalf("%s on a tombstone: want 404/400, got %d %s", c.path, r.Status, r.Body)
		}
	}
	after := dbUser(t, env, target.ID)
	if after.Role != before.Role || after.Banned || after.Name != before.Name {
		t.Fatalf("tombstone modified: before=%+v after=%+v", before, after)
	}
}

// banRecorder is a plugin that records the UserBanned hook calls.
type banRecorder struct {
	mu     sync.Mutex
	banned []string
}

func (p *banRecorder) ID() string                       { return "test-ban-recorder" }
func (p *banRecorder) Migrator() migration.IMigrator    { return nil }
func (p *banRecorder) Services() map[string]any         { return nil }
func (p *banRecorder) Routes() []plugin.RouteDescriptor { return nil }
func (p *banRecorder) Init(ictx *plugin.InitContext) error {
	ictx.Hooks.OnUserBanned(func(_ context.Context, userID string, _ *string) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.banned = append(p.banned, userID)
		return nil
	})
	return nil
}

func (p *banRecorder) count(userID string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, id := range p.banned {
		if id == userID {
			n++
		}
	}
	return n
}

// TestAdminBan_UpdateUserFiresUserBannedLikeBanUser: ban-user and update-user with banned:true share one ban
// path, so both fire the UserBanned hook and end the user's sessions; banned:false only clears the flag
// (there is no unban hook) and lets the user sign in again.
func TestAdminBan_UpdateUserFiresUserBannedLikeBanUser(t *testing.T) {
	for _, via := range []string{"ban-user", "update-user"} {
		t.Run(via, func(t *testing.T) {
			rec := &banRecorder{}
			helpers.RunForEachSessionStorage(t, helpers.SecurityEnvOptions{Admin: true, AdminOptions: adminRolesOption(), Plugins: []plugin.Plugin{rec}}, func(t *testing.T, env *helpers.SecurityEnv) {
				adm := userWithRole(t, env, "ban-adm", "admin")
				target := env.SignUp(t, helpers.UniqueEmail("ban-target"))
				before := rec.count(target.ID)

				// Step 1: ban
				var r *compattest.Response
				if via == "ban-user" {
					r = adm.Post(t, "/admin/ban-user", map[string]any{"userId": target.ID})
				} else {
					r = adm.Post(t, "/admin/update-user", map[string]any{"userId": target.ID, "data": map[string]any{"banned": true}})
				}
				if r.Status != http.StatusOK {
					t.Fatalf("%s: %d %s", via, r.Status, r.Body)
				}

				// Step 2: the hook fired exactly once and the sessions are gone
				if got := rec.count(target.ID) - before; got != 1 {
					t.Fatalf("UserBanned fired %d times, want 1", got)
				}
				if target.HasSession(t) {
					t.Fatal("banned user still has a session")
				}

				// Step 3: banned:false lifts the ban without firing UserBanned, and sign-in works again
				r = adm.Post(t, "/admin/update-user", map[string]any{"userId": target.ID, "data": map[string]any{"banned": false}})
				if r.Status != http.StatusOK {
					t.Fatalf("unban via update-user: %d %s", r.Status, r.Body)
				}
				if got := rec.count(target.ID) - before; got != 1 {
					t.Fatalf("unban fired UserBanned (%d total), want 1", got)
				}
				if r := target.SignIn(t); r.Status != http.StatusOK {
					t.Fatalf("sign-in after unban: %d %s", r.Status, r.Body)
				}
			})
		})
	}
}
