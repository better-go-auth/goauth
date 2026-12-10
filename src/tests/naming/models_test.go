package naming_test

import (
	"context"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"reflect"
	"strings"
	"testing"

	bettergoauth "github.com/better-go-auth/goauth"
	loc_conf "github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/better-go-auth/goauth/src/plugins/admin"
	"github.com/better-go-auth/goauth/src/plugins/jwt"
	jwtconfig "github.com/better-go-auth/goauth/src/plugins/jwt/config"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestCollisionChecks covers the start-up collision errors and MustSetupGoAuth.
func TestCollisionChecks(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		t.Run("TableNames maps two models to one table", func(t *testing.T) {
			db := openDB(t, d, nil)
			opts := options(t, db, func(g *loc_conf.GoAuthConfig) { g.TableNames = map[string]string{"user": "same", "session": "same"} })
			if _, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), opts); err == nil || !strings.Contains(err.Error(), "same") {
				t.Fatalf("want a collision error, got %v", err)
			}
		})
		t.Run("MustSetupGoAuth panics", func(t *testing.T) {
			db := openDB(t, d, nil)
			opts := options(t, db, func(g *loc_conf.GoAuthConfig) { g.TableNames = map[string]string{"user": "same", "session": "same"} })
			defer func() {
				if recover() == nil {
					t.Fatal("MustSetupGoAuth must panic on error")
				}
			}()
			bettergoauth.MustSetupGoAuth(context.Background(), mustAPI(), opts)
		})
		t.Run("MustSetupGoAuth returns the instance on success", func(t *testing.T) {
			db := openDB(t, d, nil)
			if g := bettergoauth.MustSetupGoAuth(context.Background(), mustAPI(), options(t, db, nil)); g == nil {
				t.Fatal("nil GoAuth")
			}
		})
		t.Run("re-wrapping the same DB with a different config", func(t *testing.T) {
			db := openDB(t, d, nil)
			boot(t, options(t, db, func(g *loc_conf.GoAuthConfig) { g.TablePrefix = "a_" }))
			opts := options(t, db, func(g *loc_conf.GoAuthConfig) { g.TablePrefix = "b_" })
			if _, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), opts); err == nil || !strings.Contains(err.Error(), "different naming") {
				t.Fatalf("want a different-config error, got %v", err)
			}
		})
		t.Run("the same config twice on one DB is fine", func(t *testing.T) {
			db := openDB(t, d, nil)
			boot(t, options(t, db, nil))
			boot(t, options(t, db, nil))
		})
		t.Run("unknown column override", func(t *testing.T) {
			db := openDB(t, d, nil)
			opts := options(t, db, func(g *loc_conf.GoAuthConfig) { g.Columns = map[string]map[string]string{"user": {"nope": "x"}} })
			if _, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), opts); err == nil {
				t.Fatal("want an error for an unknown field")
			}
		})
		t.Run("unknown migration mode", func(t *testing.T) {
			db := openDB(t, d, nil)
			opts := options(t, db, func(g *loc_conf.GoAuthConfig) { g.Migration = 99 })
			if _, err := bettergoauth.SetupGoAuth(context.Background(), mustAPI(), opts); err == nil {
				t.Fatal("want an error for an unknown migration mode")
			}
		})
	})
}

// TestModels: core + plugin models exactly once, core first.
func TestModels(t *testing.T) {
	db := openDB(t, "sqlite", nil)
	plugins := newPlugins(t, db)
	all := bettergoauth.Models(plugins...)

	// Step 1: 4 core + 6 org + jwk + two-factor + passkey
	var names []string
	seen := map[reflect.Type]bool{}
	for _, m := range all {
		typ := reflect.TypeOf(m)
		if typ.Kind() != reflect.Ptr {
			t.Fatalf("%T is not a pointer", m)
		}
		if seen[typ] {
			t.Fatalf("%v listed twice", typ)
		}
		seen[typ] = true
		names = append(names, typ.Elem().Name())
	}
	want := "User,Session,Account,Verification,Organization,Member,Invitation,Team,TeamMember,OrganizationRole,JWK,TwoFactor,Passkey"
	if got := strings.Join(names, ","); got != want {
		t.Fatalf("models:\n got %s\nwant %s", got, want)
	}

	// Step 2: no plugins = core only; a plugin passed twice and a plugin without tables add nothing
	if got := len(bettergoauth.Models()); got != 4 {
		t.Fatalf("core models: %d", got)
	}
	adm, err := admin.NewWithGorm(db)
	if err != nil {
		t.Fatal(err)
	}
	jw := jwt.New(jwtconfig.JWTConfig{})
	if got := len(bettergoauth.Models(adm, jw, jw, nil)); got != 5 {
		t.Fatalf("core + jwk once: %d", got)
	}

	// Step 3: the instance reports the same models, available without Init
	if got := len(bettergoauth.Models(newFreshPlugins(t)...)); got != 13 {
		t.Fatalf("static models of unstarted plugins: %d", got)
	}
	e := boot(t, options(t, db, nil))
	if got := len(e.Auth.Models()); got != 13 {
		t.Fatalf("instance models: %d", got)
	}
}

func newFreshPlugins(t *testing.T) []plugin.Plugin {
	return newPlugins(t, openDB(t, "sqlite", nil))
}

// TestAutoMigrateOfModelsMatchesSetup: gorm's AutoMigrate of goauth.Models with gormstore.Namer creates the same
// schema as SetupGoAuth's Auto mode - the guarantee that makes Models usable by Atlas and by the host.
func TestAutoMigrateOfModelsMatchesSetup(t *testing.T) {
	forEachPreset(t, func(t *testing.T, d dialect, p preset) {
		// Step 1: the schema SetupGoAuth creates
		dbA := openDB(t, d, p.host)
		optsA := options(t, dbA, p.mutate)
		boot(t, optsA)
		want := dumpSchema(dbA)

		// Step 2: the host path: Namer on a fresh database, then AutoMigrate(Models)
		dbB := openDB(t, d, p.host)
		optsB := options(t, dbB, p.mutate)
		ns, err := gormstore.Namer(p.host, optsB.AuthConfig, bettergoauth.Models(optsB.Plugins...))
		if err != nil {
			t.Fatal(err)
		}
		dbB.Config.NamingStrategy = ns
		if err := dbB.AutoMigrate(bettergoauth.Models(optsB.Plugins...)...); err != nil {
			t.Fatalf("AutoMigrate(Models): %v", err)
		}
		got := dumpSchema(dbB)
		if got != want {
			t.Fatalf("schemas differ.\n--- AutoMigrate(Models) ---\n%s\n--- SetupGoAuth ---\n%s", got, want)
		}
	})
}

// TestPlainNamerFallback: a loader that parses goauth's models with a plain namer (Atlas's gormschema) still
// gets the configured names, because Namer records the default.
func TestPlainNamerFallback(t *testing.T) {
	forEachDialect(t, func(t *testing.T, d dialect) {
		db := openDB(t, d, nil)
		opts := options(t, db, func(g *loc_conf.GoAuthConfig) { g.TablePrefix = "plain_" })
		if _, err := gormstore.Namer(nil, opts.AuthConfig, bettergoauth.Models(opts.Plugins...)); err != nil {
			t.Fatal(err)
		}
		plain, err := gorm.Open(db.Dialector, &gorm.Config{Logger: logger.Discard})
		if err != nil {
			t.Fatal(err)
		}
		if err := plain.AutoMigrate(models.CoreModels()...); err != nil {
			t.Fatal(err)
		}
		if !plain.Migrator().HasTable("plain_user") || !plain.Migrator().HasTable("plain_session") {
			t.Fatalf("plain namer must fall back to the configured default: %v", tableNames(plain))
		}
	})
}
