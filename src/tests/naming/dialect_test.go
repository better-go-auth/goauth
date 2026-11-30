package naming_test

import (
	"context"
	"testing"

	bettergoauth "github.com/better-go-auth/goauth"
	"github.com/better-go-auth/goauth/src/common/gormutil"
	loc_conf "github.com/better-go-auth/goauth/src/config"
	coremodels "github.com/better-go-auth/goauth/src/models"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	tfmodels "github.com/better-go-auth/goauth/src/plugins/two-factor/models"
)

// TestMigrateTwiceIsIdempotent: a second SetupGoAuth on an existing schema (the upgrade path every restart
// takes) neither errors nor changes anything, under every preset on every engine.
func TestMigrateTwiceIsIdempotent(t *testing.T) {
	forEachPreset(t, func(t *testing.T, d dialect, p preset) {
		// Step 1: first boot creates the schema
		db := openDB(t, d, p.host)
		e := boot(t, options(t, db, p.mutate))
		first := dumpSchema(db)
		userID, _ := e.signUpSignInSession(t, "twice@example.com")

		// Step 2: second boot on the same database (fresh options and API, same config)
		api, _ := newAPI()
		if _, err := bettergoauth.SetupGoAuth(context.Background(), api, options(t, db, p.mutate)); err != nil {
			t.Fatalf("second SetupGoAuth: %v", err)
		}

		// Step 3: schema and data are untouched
		if second := dumpSchema(db); second != first {
			t.Fatalf("second migration changed the schema.\n--- first ---\n%s\n--- second ---\n%s", first, second)
		}
		var n int64
		if err := db.Table(p.userTable).Where("id = ?", userID).Count(&n).Error; err != nil || n != 1 {
			t.Fatalf("user lost after the second migration: n=%d err=%v", n, err)
		}
	})
}

// TestMixedCaseTablesQuoted: the raw SQL goauth builds (duplicate pre-check) quotes every identifier, so the
// mixed-case tables (teamMember, organizationRole, twoFactor) and camelCase columns work on PostgreSQL, which
// folds unquoted names to lower case.
func TestMixedCaseTablesQuoted(t *testing.T) {
	forEachPreset(t, func(t *testing.T, d dialect, p preset) {
		db := openDB(t, d, p.host)
		boot(t, options(t, db, p.mutate))
		for _, c := range []struct {
			model  any
			fields []string
		}{
			{&orgmodels.TeamMember{}, []string{"TeamID", "UserID"}},
			{&orgmodels.OrganizationRole{}, []string{"OrganizationID", "Role"}},
			{&orgmodels.Member{}, []string{"OrganizationID", "UserID"}},
			{&tfmodels.TwoFactor{}, []string{"UserID"}},
			{&coremodels.Session{}, []string{"Token"}},
		} {
			n, table, err := gormutil.CountDuplicates(db, c.model, c.fields...)
			if err != nil || n != 0 {
				t.Errorf("CountDuplicates(%T) on %s: n=%d err=%v", c.model, table, n, err)
			}
		}
	})
}

// caseCase is one naming configuration the MySQL collation fix must follow.
type caseCase struct {
	name                   string
	mutate                 func(*loc_conf.GoAuthConfig)
	sessionTable, tokenCol string
	userTable, usernameCol string
}

func caseCases() []caseCase {
	return []caseCase{
		{name: "default", sessionTable: "session", tokenCol: "token", userTable: "user", usernameCol: "username"},
		{name: "table-prefix", mutate: func(g *loc_conf.GoAuthConfig) { g.TablePrefix = "ba_" },
			sessionTable: "ba_session", tokenCol: "token", userTable: "ba_user", usernameCol: "username"},
		{name: "table-names-override", mutate: func(g *loc_conf.GoAuthConfig) {
			g.TableNames = map[string]string{"session": "auth_sessions", "user": "auth_users"}
		}, sessionTable: "auth_sessions", tokenCol: "token", userTable: "auth_users", usernameCol: "username"},
		{name: "column-camel", mutate: func(g *loc_conf.GoAuthConfig) { g.ColumnCase = loc_conf.ColumnCamel },
			sessionTable: "session", tokenCol: "token", userTable: "user", usernameCol: "username"},
		{name: "columns-override", mutate: func(g *loc_conf.GoAuthConfig) {
			g.Columns = map[string]map[string]string{"session": {"token": "session_token"}, "user": {"username": "login_name"}}
		}, sessionTable: "session", tokenCol: "session_token", userTable: "user", usernameCol: "login_name"},
		{name: "gorm", mutate: func(g *loc_conf.GoAuthConfig) { g.UseGORMNaming() },
			sessionTable: "sessions", tokenCol: "token", userTable: "users", usernameCol: "username"},
	}
}

// flipCase swaps the case of every letter.
func flipCase(s string) string {
	out := []rune(s)
	for i, r := range out {
		switch {
		case r >= 'a' && r <= 'z':
			out[i] = r - 32
		case r >= 'A' && r <= 'Z':
			out[i] = r + 32
		}
	}
	return string(out)
}

// TestCaseSensitiveTokens: session tokens and usernames compare exactly on every engine. On MySQL that is the
// caseSensitiveTokens migration (ALTER of the resolved table / column to utf8mb4_bin), which must follow the
// table prefix, table name overrides, camelCase columns, column overrides and the GORM preset.
func TestCaseSensitiveTokens(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		for _, c := range caseCases() {
			t.Run(c.name, func(t *testing.T) {
				db := openDB(t, d, nil)
				e := boot(t, options(t, db, c.mutate))
				userID, _ := e.signUpSignInSession(t, "case@example.com")

				// Step 1: on MySQL the resolved columns carry the binary collation
				if d == "mysql" {
					for _, col := range [][2]string{{c.sessionTable, c.tokenCol}, {c.userTable, c.usernameCol}} {
						var coll string
						err := db.Raw("select collation_name from information_schema.columns where table_schema = database() and table_name = ? and column_name = ?", col[0], col[1]).Scan(&coll).Error
						if err != nil || coll != "utf8mb4_bin" {
							t.Errorf("collation of %s.%s: %q (err %v), want utf8mb4_bin", col[0], col[1], coll, err)
						}
					}
				}

				// Step 2: a session token only matches with its exact case
				var token string
				if err := db.Table(c.sessionTable).Select(c.tokenCol).Row().Scan(&token); err != nil {
					t.Fatalf("read the session token from %s.%s: %v", c.sessionTable, c.tokenCol, err)
				}
				flipped := flipCase(token)
				if flipped == token {
					t.Fatalf("token %q has no letters to flip", token)
				}
				var exact, other int64
				db.Table(c.sessionTable).Where(c.tokenCol+" = ?", token).Count(&exact)
				db.Table(c.sessionTable).Where(c.tokenCol+" = ?", flipped).Count(&other)
				if exact != 1 || other != 0 {
					t.Fatalf("token lookup: exact=%d case-differing=%d, want 1 and 0", exact, other)
				}
				if sw, err := e.Auth.Sessions().Get(context.Background(), flipped); err == nil && sw != nil {
					t.Fatalf("a session token with different case resolved a session: %+v", sw)
				}

				// Step 3: a username only matches with its exact case
				if err := db.Table(c.userTable).Where("id = ?", userID).Update(c.usernameCol, "MixedCase").Error; err != nil {
					t.Fatal(err)
				}
				db.Table(c.userTable).Where(c.usernameCol+" = ?", "MixedCase").Count(&exact)
				db.Table(c.userTable).Where(c.usernameCol+" = ?", "mixedcase").Count(&other)
				if exact != 1 || other != 0 {
					t.Fatalf("username lookup: exact=%d case-differing=%d, want 1 and 0", exact, other)
				}

				// Step 4: booting again keeps the collation and the data
				api, _ := newAPI()
				if _, err := bettergoauth.SetupGoAuth(context.Background(), api, options(t, db, c.mutate)); err != nil {
					t.Fatalf("second SetupGoAuth: %v", err)
				}
				db.Table(c.sessionTable).Where(c.tokenCol+" = ?", flipped).Count(&other)
				if other != 0 {
					t.Fatalf("token lookup after re-migration matched a case-differing token")
				}
			})
		}
	})
}
