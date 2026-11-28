package naming_test

import (
	"strings"
	"testing"

	loc_conf "github.com/better-go-auth/goauth/src/config"
)

// TestDefaultSchemaUnchanged: the default preset produces exactly the tables, columns, indexes and foreign
// keys goauth produced before naming was configurable (existing databases keep working).
func TestDefaultSchemaUnchanged(t *testing.T) {
	db := openSQLite(t, nil)
	boot(t, options(t, db, nil))
	got := dumpSchema(db)
	if got != defaultSchemaGolden {
		t.Fatalf("default schema changed.\n--- got ---\n%s\n--- want ---\n%s", got, defaultSchemaGolden)
	}
}

// TestGORMPresetTablesAndColumns: the GORM preset names goauth's tables like host models.
func TestGORMPresetTablesAndColumns(t *testing.T) {
	db := openSQLite(t, nil)
	boot(t, options(t, db, func(g *loc_conf.GoAuthConfig) { g.UseGORMNaming() }))
	got := strings.Join(tableNames(db), ",")
	want := "accounts,invitations,jwks,members,organization_roles,organizations,passkeys,sessions,team_members,teams,two_factors,users,verifications"
	if got != want {
		t.Fatalf("tables:\n got %s\nwant %s", got, want)
	}
	var cols []string
	db.Raw("select name from pragma_table_info('users')").Scan(&cols)
	for _, c := range []string{"email_verified", "created_at", "two_factor_enabled"} {
		if !contains(cols, c) {
			t.Errorf("users has no column %s: %v", c, cols)
		}
	}
	db.Raw("select name from pragma_table_info('passkeys')").Scan(&cols)
	if !contains(cols, "aa_guid") {
		t.Errorf("GORM preset must use the host namer's column for AAGUID: %v", cols)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
