package naming_test

import (
	"context"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"strings"
	"testing"

	bettergoauth "github.com/better-go-auth/goauth"
	goauthmodels "github.com/better-go-auth/goauth/models"
	loc_conf "github.com/better-go-auth/goauth/src/config"
	"gorm.io/gorm/schema"
)

// Course is a host model that relates to goauth's User.
type Course struct {
	ID      string `gorm:"primaryKey;size:255"`
	OwnerID string `gorm:"size:255;not null"`
	Title   string
	Owner   goauthmodels.User `gorm:"foreignKey:OwnerID"`
}

// User is a host struct that happens to share goauth's struct name.
type User struct {
	ID   uint `gorm:"primaryKey"`
	Nick string
}

// TestHostRelation: a host model with a foreign key to goauth's User migrates on the same *gorm.DB after
// SetupGoAuth, and Preload / Joins return the user under every preset.
func TestHostRelation(t *testing.T) {
	forEachPreset(t, func(t *testing.T, d dialect, p preset) {
		db := openDB(t, d, p.host)
		e := boot(t, options(t, db, p.mutate))
		userID, _ := e.signUpSignInSession(t, "owner@example.com")

		// Step 1: the host migrates its own model; its FK points at goauth's (renamed) user table
		if err := db.AutoMigrate(&Course{}); err != nil {
			t.Fatalf("host AutoMigrate: %v", err)
		}
		fks := foreignKeys(db, courseTable(p))
		if len(fks) != 1 || !strings.Contains(fks[0], "->"+p.userTable+".") {
			t.Fatalf("course foreign keys: %+v, want one to %s", fks, p.userTable)
		}

		// Step 2: Preload
		if err := db.Create(&Course{ID: "c1", OwnerID: userID, Title: "Go"}).Error; err != nil {
			t.Fatal(err)
		}
		var viaPreload Course
		if err := db.Preload("Owner").Take(&viaPreload, "id = ?", "c1").Error; err != nil {
			t.Fatalf("Preload: %v", err)
		}
		if viaPreload.Owner.ID != userID || viaPreload.Owner.Email != "owner@example.com" {
			t.Fatalf("Preload owner: %+v", viaPreload.Owner)
		}

		// Step 3: Joins
		var viaJoin Course
		if err := db.Joins("Owner").Where(&Course{ID: "c1"}).Take(&viaJoin).Error; err != nil {
			t.Fatalf("Joins: %v", err)
		}
		if viaJoin.Owner.ID != userID || !viaJoin.Owner.CreatedAt.Equal(viaPreload.Owner.CreatedAt) {
			t.Fatalf("Joins owner: %+v", viaJoin.Owner)
		}
	})
}

// courseTable is the host's table for Course under the preset's host namer (goauth never changes it).
func courseTable(p preset) string {
	if p.host != nil {
		return p.host.TableName("Course")
	}
	return "courses"
}

// TestHostStructNamedUser: a host struct called User never collides with goauth's.
func TestHostStructNamedUser(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		db := openDB(t, d, nil)
		e := boot(t, options(t, db, nil))
		if err := db.AutoMigrate(&User{}); err != nil {
			t.Fatal(err)
		}
		// the host's table keeps the host's convention, goauth's keeps its own
		if got := strings.Join(tableNames(db), ","); !strings.Contains(got, ",user,") && !strings.HasPrefix(got, "user,") {
			t.Fatalf("goauth's user table missing: %s", got)
		}
		if !db.Migrator().HasTable("users") || !db.Migrator().HasTable("user") {
			t.Fatalf("want separate users (host) and user (goauth) tables: %v", tableNames(db))
		}
		if err := db.Create(&User{Nick: "host"}).Error; err != nil {
			t.Fatal(err)
		}
		e.signUpSignInSession(t, "both@example.com")
		var hostUsers, authUsers int64
		db.Table("users").Count(&hostUsers)
		db.Table("user").Count(&authUsers)
		if hostUsers != 1 || authUsers != 1 {
			t.Fatalf("host users %d, goauth users %d, want 1 and 1", hostUsers, authUsers)
		}
	})
}

// TestHostUserCollidesUnderGORMNaming: under the GORM preset both would live on "users"; gormstore.WithHostModels reports it
// and a TableNames override resolves it.
func TestHostUserCollidesUnderGORMNaming(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		// Step 1: collision is an error
		db := openDB(t, d, nil)
		opts := options(t, db, func(g *loc_conf.GoAuthConfig) { g.UseGORMNaming() })
		opts.Store = gormstore.New(db, gormstore.WithHostModels(&User{}))
		_, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), opts)
		if err == nil || !strings.Contains(err.Error(), `"users"`) {
			t.Fatalf("want a table collision error, got %v", err)
		}
		// Step 2: renaming goauth's table resolves it
		db2 := openDB(t, d, nil)
		opts2 := options(t, db2, func(g *loc_conf.GoAuthConfig) {
			g.UseGORMNaming()
			g.TableNames = map[string]string{"user": "auth_users"}
		})
		opts2.Store = gormstore.New(db2, gormstore.WithHostModels(&User{}))
		e := boot(t, opts2)
		if err := db2.AutoMigrate(&User{}); err != nil {
			t.Fatal(err)
		}
		e.signUpSignInSession(t, "renamed@example.com")
	})
}

// TestHostNamerSingular: a host with SingularTable puts its User on "user": the default preset collides and
// gormstore.WithHostModels says so.
func TestHostNamerSingular(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		db := openDB(t, d, schema.NamingStrategy{SingularTable: true})
		opts := options(t, db, nil)
		opts.Store = gormstore.New(db, gormstore.WithHostModels(&User{}))
		if _, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), opts); err == nil || !strings.Contains(err.Error(), `"user"`) {
			t.Fatalf("want a collision error, got %v", err)
		}
	})
}

// TestNamerNotReplaced: goauth wraps the host's NamingStrategy; host models keep the host's settings.
func TestNamerNotReplaced(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		host := schema.NamingStrategy{TablePrefix: "h_", SingularTable: true}
		db := openDB(t, d, host)
		boot(t, options(t, db, nil))
		if err := db.AutoMigrate(&Course{}); err != nil {
			t.Fatal(err)
		}
		if !db.Migrator().HasTable("h_course") {
			t.Fatalf("host model must follow the host's naming: %v", tableNames(db))
		}
		if !db.Migrator().HasTable("user") {
			t.Fatalf("goauth tables use better-auth names without the host prefix: %v", tableNames(db))
		}
	})
}
