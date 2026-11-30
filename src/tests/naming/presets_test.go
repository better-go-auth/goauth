package naming_test

import (
	"encoding/json"
	"testing"

	loc_conf "github.com/better-go-auth/goauth/src/config"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	"gorm.io/gorm/schema"
)

// preset is one naming configuration the end-to-end tests run under.
type preset struct {
	name   string
	host   schema.Namer
	mutate func(*loc_conf.GoAuthConfig)
	// the tables and columns the preset produces for the user table and the user's email-verified column
	userTable, verifiedCol string
	sessionTable           string
}

func presets() []preset {
	return []preset{
		{name: "default", userTable: "user", verifiedCol: "email_verified", sessionTable: "session"},
		{name: "gorm", mutate: func(g *loc_conf.GoAuthConfig) { g.UseGORMNaming() }, userTable: "users", verifiedCol: "email_verified", sessionTable: "sessions"},
		{name: "gorm-host-singular-prefix", host: schema.NamingStrategy{SingularTable: true, TablePrefix: "app_"},
			mutate: func(g *loc_conf.GoAuthConfig) { g.Naming = loc_conf.NamingGORM }, userTable: "app_user", verifiedCol: "email_verified", sessionTable: "app_session"},
		{name: "camel-prefix-overrides", mutate: func(g *loc_conf.GoAuthConfig) {
			g.ColumnCase = loc_conf.ColumnCamel
			g.TablePrefix = "ba_"
			g.TableNames = map[string]string{"user": "app_users"}
			g.Columns = map[string]map[string]string{"user": {"emailVerified": "email_ok"}, "session": {"token": "session_token"}}
		}, userTable: "ba_app_users", verifiedCol: "email_ok", sessionTable: "ba_session"},
	}
}

// TestPresetsEndToEnd runs sign-up, sign-in, get-session and the organization flow through SetupGoAuth under
// every preset: goauth's own repositories must work with whatever names the preset produces.
func TestPresetsEndToEnd(t *testing.T) {
	forEachPreset(t, func(t *testing.T, d dialect, p preset) {
		db := openDB(t, d, p.host)
		e := boot(t, options(t, db, p.mutate))

		// Step 1: sign-up + sign-in + get-session
		userID, cookies := e.signUpSignInSession(t, "e2e@example.com")

		// Step 2: the physical names are the preset's
		var n int64
		if err := db.Table(p.userTable).Where("id = ?", userID).Count(&n).Error; err != nil || n != 1 {
			t.Fatalf("user row in table %q: n=%d err=%v", p.userTable, n, err)
		}
		cols := columnNames(db, p.userTable)
		if !contains(cols, p.verifiedCol) {
			t.Fatalf("table %s has no column %s: %v", p.userTable, p.verifiedCol, cols)
		}

		// Step 3: the organization plugin (members, organizations) works too
		rec := e.do(t, "POST", "/api/auth/organization/create", map[string]any{"name": "Acme", "slug": "acme-" + p.name}, cookies)
		if rec.Code/100 != 2 {
			t.Fatalf("organization/create: %d %s", rec.Code, rec.Body.String())
		}
		var created struct {
			ID      string `json:"id"`
			Members []struct {
				UserID string `json:"userId"`
			} `json:"members"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
			t.Fatalf("organization body %s: %v", rec.Body.String(), err)
		}
		// the creator became a member (member table, organization_id / user_id columns)
		var members []orgmodels.Member
		if err := db.Where(&orgmodels.Member{OrganizationID: created.ID}, "OrganizationID").Find(&members).Error; err != nil || len(members) != 1 || members[0].UserID != userID {
			t.Fatalf("members of the new organization: %+v err=%v", members, err)
		}
		rec = e.do(t, "GET", "/api/auth/organization/list", nil, cookies)
		if rec.Code != 200 {
			t.Fatalf("organization/list: %d %s", rec.Code, rec.Body.String())
		}

		// Step 4: sign-out revokes the session
		rec = e.do(t, "POST", "/api/auth/sign-out", map[string]any{}, cookies)
		if rec.Code != 200 {
			t.Fatalf("sign-out: %d %s", rec.Code, rec.Body.String())
		}
	})
}

// forEachPreset runs fn for every dialect x preset combination as nested subtests.
func forEachPreset(t *testing.T, fn func(t *testing.T, d dialect, p preset)) {
	t.Helper()
	forEachDialect(t, func(t *testing.T, d dialect) {
		for _, p := range presets() {
			t.Run(p.name, func(t *testing.T) { fn(t, d, p) })
		}
	})
}
