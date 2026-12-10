package naming_test

import (
	"context"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"strings"
	"testing"

	bettergoauth "github.com/better-go-auth/goauth"
	loc_conf "github.com/better-go-auth/goauth/src/config"
	coremodels "github.com/better-go-auth/goauth/src/models"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	"gorm.io/gorm"
)

// hostMigrate is what a host that owns the DDL does: configure naming, then AutoMigrate goauth's models.
func hostMigrate(t *testing.T, db *gorm.DB, opts bettergoauth.GoAuthOptions) {
	t.Helper()
	ns, err := gormstore.Namer(nil, opts.AuthConfig, bettergoauth.Models(opts.Plugins...))
	if err != nil {
		t.Fatal(err)
	}
	db.Config.NamingStrategy = ns
	if err := db.AutoMigrate(bettergoauth.Models(opts.Plugins...)...); err != nil {
		t.Fatalf("host AutoMigrate: %v", err)
	}
}

// TestMigrateVerify: fails listing what is missing, passes once the host migrated.
func TestMigrateVerify(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		verify := func(g *loc_conf.GoAuthConfig) { g.Migration = loc_conf.MigrateVerify }

		// Step 1: an empty database lists the missing tables, and nothing is created
		db := openDB(t, d, nil)
		_, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), options(t, db, verify))
		if err == nil {
			t.Fatal("verify on an empty database must fail")
		}
		for _, want := range []string{`table "user"`, `table "session"`, `table "member"`, `table "passkey"`, `table "jwks"`, `table "twoFactor"`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error does not mention %s: %v", want, err)
			}
		}
		if got := tableNames(db); len(got) != 0 {
			t.Fatalf("verify must not create tables: %v", got)
		}

		// Step 2: a missing column is named
		db2 := openDB(t, d, nil)
		hostMigrate(t, db2, options(t, db2, verify))
		if err := db2.Migrator().DropColumn(&coremodels.User{}, "Bio"); err != nil {
			t.Fatal(err)
		}
		// a fresh *gorm.DB handle would re-wrap; reuse the migrated database (same config)
		_, err = bettergoauth.SetupGoAuth(context.Background(), mustAPI(), options(t, db2, verify))
		if err == nil || !strings.Contains(err.Error(), `column "bio" of table "user"`) {
			t.Fatalf("want the missing column named, got %v", err)
		}

		// Step 3: after the host migrated everything, verify passes and boots
		db3 := openDB(t, d, nil)
		hostMigrate(t, db3, options(t, db3, verify))
		e := boot(t, options(t, db3, verify))
		e.signUpSignInSession(t, "verified@example.com")

		// Step 4: verify checks the preset's names, not better-auth's
		db4 := openDB(t, d, nil)
		hostMigrate(t, db4, options(t, db4, nil)) // better-auth names
		gormVerify := func(g *loc_conf.GoAuthConfig) { g.Migration = loc_conf.MigrateVerify; g.UseGORMNaming() }
		db5 := openDB(t, d, nil)
		if _, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), options(t, db5, gormVerify)); err == nil || !strings.Contains(err.Error(), `table "users"`) {
			t.Fatalf("want the GORM-named table reported, got %v", err)
		}
	})
}

// TestMigrateOff: nothing is created and nothing is checked.
func TestMigrateOff(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		db := openDB(t, d, nil)
		boot(t, options(t, db, func(g *loc_conf.GoAuthConfig) { g.Migration = loc_conf.MigrateOff }))
		if got := tableNames(db); len(got) != 0 {
			t.Fatalf("MigrateOff must not create tables: %v", got)
		}
	})
}

// TestMigrateAutoWithCustomMigrator: opts.Migrator still replaces the core migrator in Auto mode.
func TestMigrateAutoWithCustomMigrator(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		db := openDB(t, d, nil)
		called := false
		opts := options(t, db, nil)
		opts.Plugins = nil // plugin tables reference the core tables the custom migrator skips
		opts.Migrator = migratorFunc(func(context.Context) error { called = true; return nil })
		boot(t, opts)
		if !called {
			t.Fatal("custom migrator not called")
		}
		if db.Migrator().HasTable("user") {
			t.Fatal("the core migrator must not run when a custom one is set")
		}
	})
}

type migratorFunc func(context.Context) error

func (f migratorFunc) Migrate(ctx context.Context) error { return f(ctx) }

// TestDuplicateMembersBlockAutoMigration: a database that already holds duplicate memberships fails the Auto
// migration with a clear error (the unique index would otherwise fail inside AutoMigrate).
func TestDuplicateMembersBlockAutoMigration(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		// Step 1: a legacy database: current schema without the unique member index
		db := openDB(t, d, nil)
		e := boot(t, options(t, db, nil))
		if err := db.Migrator().DropIndex(&orgmodels.Member{}, "idx_member_org_user"); err != nil {
			t.Fatal(err)
		}
		// the member rows reference a real user and organization: PostgreSQL and MySQL enforce the foreign keys
		userID, _ := e.signUpSignInSession(t, "dup@example.com")
		if err := db.Create(&orgmodels.Organization{Base: baseWith("o1"), Name: "Dup", Slug: "dup", Status: "active"}).Error; err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"m1", "m2"} {
			if err := db.Create(&orgmodels.Member{Base: baseWith(id), OrganizationID: "o1", UserID: userID, Role: "member"}).Error; err != nil {
				t.Fatal(err)
			}
		}
		// Step 2: migrating again fails naming the table, the index and the count
		_, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), options(t, db, nil))
		if err == nil {
			t.Fatal("duplicate memberships must fail the migration")
		}
		for _, want := range []string{`"member"`, "idx_member_org_user", "1 duplicated"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %s", err, want)
			}
		}
		// Step 3: once cleaned up the migration recreates the index
		if err := db.Delete(&orgmodels.Member{}, "id = ?", "m2").Error; err != nil {
			t.Fatal(err)
		}
		boot(t, options(t, db, nil))
		if !db.Migrator().HasIndex(&orgmodels.Member{}, "idx_member_org_user") {
			t.Fatal("index must be created after the duplicates are gone")
		}
	})
}
