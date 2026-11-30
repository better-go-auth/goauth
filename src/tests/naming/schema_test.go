package naming_test

import (
	"sort"
	"strings"
	"testing"

	loc_conf "github.com/better-go-auth/goauth/src/config"
)

// TestDefaultSchemaUnchanged: the default preset produces exactly the tables, columns, indexes and foreign
// keys goauth produced before naming was configurable (existing databases keep working). SQLite compares the
// full golden dump; PostgreSQL and MySQL assert the same table, column, named index and foreign key names
// (the golden's names are engine independent, only the column types differ).
func TestDefaultSchemaUnchanged(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		db := openDB(t, d, nil)
		boot(t, options(t, db, nil))
		if d == "sqlite" {
			got := dumpSchema(db)
			if got != defaultSchemaGolden {
				t.Fatalf("default schema changed.\n--- got ---\n%s\n--- want ---\n%s", got, defaultSchemaGolden)
			}
			return
		}
		want := parseGolden(defaultSchemaGolden)

		// Step 1: exactly the golden's tables (mixed-case names included)
		var wantTables []string
		for tb := range want {
			wantTables = append(wantTables, tb)
		}
		sort.Strings(wantTables)
		if got := tableNames(db); strings.Join(got, ",") != strings.Join(wantTables, ",") {
			t.Fatalf("tables:\n got %v\nwant %v", got, wantTables)
		}
		for _, tb := range wantTables {
			w := want[tb]
			// Step 2: exactly the golden's columns
			sort.Strings(w.cols)
			if got := columnNames(db, tb); strings.Join(got, ",") != strings.Join(w.cols, ",") {
				t.Errorf("columns of %s:\n got %v\nwant %v", tb, got, w.cols)
			}
			// Step 3: every named index of the golden exists with the same uniqueness and columns
			have := map[string]indexInfo{}
			for _, i := range indexes(db, tb) {
				have[i.Name] = i
			}
			for _, wi := range w.indexes {
				hi, ok := have[wi.Name]
				if !ok {
					t.Errorf("table %s: index %s missing (have %v)", tb, wi.Name, have)
					continue
				}
				if hi.Unique != wi.Unique || strings.Join(hi.Cols, ",") != strings.Join(wi.Cols, ",") {
					t.Errorf("table %s index %s: got unique=%v (%v), want unique=%v (%v)", tb, wi.Name, hi.Unique, hi.Cols, wi.Unique, wi.Cols)
				}
			}
			// Step 4: exactly the golden's foreign keys
			sort.Strings(w.fks)
			if got := foreignKeys(db, tb); strings.Join(got, ",") != strings.Join(w.fks, ",") {
				t.Errorf("foreign keys of %s:\n got %v\nwant %v", tb, got, w.fks)
			}
		}
		// the three constraints the task calls out by name
		for _, c := range []struct{ table, index string }{{"member", "idx_member_org_user"}, {"passkey", "idx_passkey_credential_id_unique"}, {"session", "idx_session_token"}} {
			found := false
			for _, i := range indexes(db, c.table) {
				found = found || (i.Name == c.index && i.Unique)
			}
			if !found {
				t.Errorf("unique index %s on %s missing", c.index, c.table)
			}
		}
	})
}

// goldenTable is one table parsed out of the SQLite golden.
type goldenTable struct {
	cols    []string
	indexes []indexInfo
	fks     []string
}

// parseGolden extracts table, column, named-index and foreign-key names from the SQLite golden dump.
func parseGolden(golden string) map[string]*goldenTable {
	out := map[string]*goldenTable{}
	var cur *goldenTable
	for _, line := range strings.Split(golden, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "T":
			cur = &goldenTable{}
			out[f[1]] = cur
		case "C":
			cur.cols = append(cur.cols, f[1])
		case "I":
			if strings.HasPrefix(f[1], "sqlite_autoindex") {
				continue
			}
			// I name u=1 (a,b)
			cols := strings.Trim(f[3], "()")
			cur.indexes = append(cur.indexes, indexInfo{Name: f[1], Unique: f[2] == "u=1", Cols: strings.Split(cols, ",")})
		case "F":
			cur.fks = append(cur.fks, f[1])
		}
	}
	return out
}

// TestGORMPresetTablesAndColumns: the GORM preset names goauth's tables like host models.
func TestGORMPresetTablesAndColumns(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		db := openDB(t, d, nil)
		boot(t, options(t, db, func(g *loc_conf.GoAuthConfig) { g.UseGORMNaming() }))
		got := strings.Join(tableNames(db), ",")
		want := "accounts,invitations,jwks,members,organization_roles,organizations,passkeys,sessions,team_members,teams,two_factors,users,verifications"
		if got != want {
			t.Fatalf("tables:\n got %s\nwant %s", got, want)
		}
		cols := columnNames(db, "users")
		for _, c := range []string{"email_verified", "created_at", "two_factor_enabled"} {
			if !contains(cols, c) {
				t.Errorf("users has no column %s: %v", c, cols)
			}
		}
		if !contains(columnNames(db, "passkeys"), "aa_guid") {
			t.Errorf("GORM preset must use the host namer's column for AAGUID: %v", columnNames(db, "passkeys"))
		}
	})
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
