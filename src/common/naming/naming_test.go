package naming_test

import (
	"testing"

	"github.com/better-go-auth/goauth/src/common/naming"
	"github.com/better-go-auth/goauth/src/models"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

func parse(t *testing.T, db *gorm.DB, model any) *schema.Schema {
	t.Helper()
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(model); err != nil {
		t.Fatalf("parse %T: %v", model, err)
	}
	return stmt.Schema
}

func openDB(t *testing.T, cfg *gorm.Config) *gorm.DB {
	t.Helper()
	cfg.Logger = logger.Discard
	db, err := gorm.Open(sqlite.Open("file::memory:"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// TestMultiTenancy: two databases in one process carry different configurations (the intent of the former
// gormutil NamingStrategy test).
func TestMultiTenancy(t *testing.T) {
	// Step 1: two databases, two prefixes and overrides
	db1 := openDB(t, &gorm.Config{})
	db2 := openDB(t, &gorm.Config{})
	if _, err := naming.Install(db1, naming.Config{TablePrefix: "tenant1_", TableNames: map[string]string{models.ModelUser: "members"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := naming.Install(db2, naming.Config{TablePrefix: "tenant2_", TableNames: map[string]string{models.ModelUser: "accounts"}}); err != nil {
		t.Fatal(err)
	}
	// Step 2: each database parses its own table names
	for _, c := range []struct {
		db      *gorm.DB
		user    string
		session string
	}{{db1, "tenant1_members", "tenant1_session"}, {db2, "tenant2_accounts", "tenant2_session"}} {
		if got := parse(t, c.db, &models.User{}).Table; got != c.user {
			t.Errorf("user table: got %q, want %q", got, c.user)
		}
		if got := parse(t, c.db, &models.Session{}).Table; got != c.session {
			t.Errorf("session table: got %q, want %q", got, c.session)
		}
	}
}

func TestDefaultsAreBetterAuthNames(t *testing.T) {
	db := openDB(t, &gorm.Config{})
	if _, err := naming.Install(db, naming.Config{}); err != nil {
		t.Fatal(err)
	}
	want := map[any]string{
		&models.User{}: "user", &models.Session{}: "session", &models.Account{}: "account", &models.Verification{}: "verification",
		&orgmodels.Organization{}: "organization", &orgmodels.Member{}: "member", &orgmodels.Invitation{}: "invitation",
		&orgmodels.Team{}: "team", &orgmodels.TeamMember{}: "teamMember", &orgmodels.OrganizationRole{}: "organizationRole",
	}
	for m, table := range want {
		if got := parse(t, db, m).Table; got != table {
			t.Errorf("%T: table %q, want %q", m, got, table)
		}
	}
	if got := parse(t, db, &models.Session{}).LookUpField("UserID").DBName; got != "user_id" {
		t.Errorf("session user column %q", got)
	}
}

func TestGORMPresetUsesHostNamer(t *testing.T) {
	// Step 1: the default host namer pluralizes
	db := openDB(t, &gorm.Config{})
	if _, err := naming.Install(db, naming.Config{Preset: naming.PresetGORM}); err != nil {
		t.Fatal(err)
	}
	for m, table := range map[any]string{
		&models.User{}: "users", &orgmodels.TeamMember{}: "team_members", &orgmodels.OrganizationRole{}: "organization_roles",
	} {
		if got := parse(t, db, m).Table; got != table {
			t.Errorf("%T: table %q, want %q", m, got, table)
		}
	}
	// Step 2: the host's settings are respected (singular tables and a host prefix)
	db2 := openDB(t, &gorm.Config{NamingStrategy: schema.NamingStrategy{SingularTable: true, TablePrefix: "app_"}})
	if _, err := naming.Install(db2, naming.Config{Preset: naming.PresetGORM}); err != nil {
		t.Fatal(err)
	}
	if got := parse(t, db2, &orgmodels.TeamMember{}).Table; got != "app_team_member" {
		t.Errorf("host settings: table %q, want app_team_member", got)
	}
	// Step 3: the goauth prefix and overrides still apply on top
	db3 := openDB(t, &gorm.Config{})
	if _, err := naming.Install(db3, naming.Config{Preset: naming.PresetGORM, TablePrefix: "x_", TableNames: map[string]string{models.ModelSession: "logins"}}); err != nil {
		t.Fatal(err)
	}
	if got := parse(t, db3, &models.Session{}).Table; got != "x_logins" {
		t.Errorf("override: table %q", got)
	}
	if got := parse(t, db3, &models.User{}).Table; got != "x_users" {
		t.Errorf("prefix: table %q", got)
	}
}

func TestColumnOverridesAndCamel(t *testing.T) {
	// Step 1: camelCase columns follow better-auth's field names
	db := openDB(t, &gorm.Config{})
	if _, err := naming.Install(db, naming.Config{ColumnCase: naming.ColumnCamel}); err != nil {
		t.Fatal(err)
	}
	user := parse(t, db, &models.User{})
	for field, col := range map[string]string{"EmailVerified": "emailVerified", "CreatedAt": "createdAt", "ID": "id", "TwoFactorEnabled": "twoFactorEnabled", "LastSeen": "lastSeen"} {
		if got := user.LookUpField(field).DBName; got != col {
			t.Errorf("camel %s: %q, want %q", field, got, col)
		}
	}
	if got := parse(t, db, &models.Session{}).LookUpField("IPAddress").DBName; got != "ipAddress" {
		t.Errorf("camel IPAddress: %q", got)
	}
	// Step 2: explicit overrides win, by json name and by Go name
	db2 := openDB(t, &gorm.Config{})
	if _, err := naming.Install(db2, naming.Config{Columns: map[string]map[string]string{
		"user": {"emailVerified": "is_verified", "Name": "full_name"},
	}}); err != nil {
		t.Fatal(err)
	}
	u2 := parse(t, db2, &models.User{})
	if got := u2.LookUpField("EmailVerified").DBName; got != "is_verified" {
		t.Errorf("override by json name: %q", got)
	}
	if got := u2.LookUpField("Name").DBName; got != "full_name" {
		t.Errorf("override by Go name: %q", got)
	}
	if got := u2.LookUpField("Email").DBName; got != "email" {
		t.Errorf("untouched column: %q", got)
	}
}

func TestInstallRules(t *testing.T) {
	db := openDB(t, &gorm.Config{})
	n1, err := naming.Install(db, naming.Config{TablePrefix: "a_"})
	if err != nil {
		t.Fatal(err)
	}
	// the same configuration reuses the Namer
	n2, err := naming.Install(db, naming.Config{TablePrefix: "a_"})
	if err != nil || n1 != n2 {
		t.Fatalf("same config: n1==n2 %v, err %v", n1 == n2, err)
	}
	// a different configuration is refused
	if _, err := naming.Install(db, naming.Config{TablePrefix: "b_"}); err == nil {
		t.Fatal("different config on the same database must fail")
	}
}

func TestValidate(t *testing.T) {
	// two models on one table
	n := naming.Wrap(nil, naming.Config{TableNames: map[string]string{"user": "same", "session": "same"}})
	if err := n.Validate(); err == nil {
		t.Error("two models on one table must fail Validate")
	}
	// unknown field in Columns
	n = naming.Wrap(nil, naming.Config{Columns: map[string]map[string]string{"user": {"nope": "x"}}})
	if err := n.Validate(); err == nil {
		t.Error("unknown field must fail Validate")
	}
	// two fields on one column
	n = naming.Wrap(nil, naming.Config{Columns: map[string]map[string]string{"user": {"name": "email"}}})
	if err := n.Validate(); err == nil {
		t.Error("two fields on one column must fail Validate")
	}
}

func TestHostDelegation(t *testing.T) {
	host := schema.NamingStrategy{TablePrefix: "h_"}
	n := naming.Wrap(host, naming.Config{})
	// host structs keep the host's names, goauth's names are not touched by the host prefix
	if got := n.TableName("Course"); got != "h_courses" {
		t.Errorf("host table: %q", got)
	}
	if got := n.ColumnName("h_courses", "OwnerID"); got != "owner_id" {
		t.Errorf("host column: %q", got)
	}
	if got := n.JoinTableName("CourseUsers"); got != host.JoinTableName("CourseUsers") {
		t.Errorf("join table: %q", got)
	}
	if got := n.IndexName("h_courses", "owner_id"); got != host.IndexName("h_courses", "owner_id") {
		t.Errorf("index name: %q", got)
	}
	if got := n.Table(models.ModelUser); got != "user" {
		t.Errorf("goauth table: %q", got)
	}
}
