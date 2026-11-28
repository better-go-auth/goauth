package goauth

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/better-go-auth/goauth/src/common/naming"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/danielgtaylor/huma/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// Models returns every GORM model goauth needs: the core models (user, session, account, verification)
// followed by the models of each given plugin that owns tables (plugin.ModelProvider), each type once, parents
// before children. It is static: no database, no Init, no SetupGoAuth, so an Atlas loader program or the
// host's own db.AutoMigrate can use it directly:
//
//	db.AutoMigrate(goauth.Models(orgPlugin, jwtPlugin)...)
//
// Names come from the *gorm.DB's NamingStrategy: configure the database with Namer (or SetupGoAuth) first.
func Models(plugins ...plugin.Plugin) []any {
	// Step 1: core models come first
	out := models.CoreModels()
	seen := make(map[reflect.Type]bool, len(out))
	for _, m := range out {
		seen[reflect.TypeOf(m)] = true
	}
	// Step 2: every plugin's models, each type once
	for _, p := range plugins {
		mp, ok := p.(plugin.ModelProvider)
		if p == nil || !ok {
			continue
		}
		for _, m := range mp.Models() {
			if t := reflect.TypeOf(m); !seen[t] {
				seen[t] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// Models returns the models of the plugins this instance was set up with (core models first).
func (g *GoAuth) Models() []any { return Models(g.options.Plugins...) }

// Namer returns the schema.Namer that gives goauth's models their configured table and column names, built
// around the host's namer (nil = GORM's default). Use it where goauth does not own the *gorm.DB, for example
// in an Atlas loader or a migration tool:
//
//	ns, _ := goauth.Namer(nil, opts)
//	gormschema.New("postgres", gormschema.WithConfig(&gorm.Config{NamingStrategy: ns})).Load(goauth.Models(plugins...)...)
//
// It also records the configuration as the default for models parsed with a plain namer. It fails on table
// collisions (two goauth models on one table, or a model of opts.HostModels on a goauth table).
func Namer(host schema.Namer, opts GoAuthOptions) (schema.Namer, error) {
	// Step 1: wrap the host's namer (an already wrapped namer is unwrapped, never nested)
	n := naming.Wrap(host, opts.GoAuth.NamingConfig())
	if err := n.Validate(); err != nil {
		return nil, err
	}
	// Step 2: refuse colliding tables
	if err := checkTables(n, Models(opts.Plugins...), opts.HostModels); err != nil {
		return nil, err
	}
	// Step 3: models parsed with a plain namer (Atlas) fall back to this configuration
	naming.SetDefault(n)
	return n, nil
}

// MustSetupGoAuth is SetupGoAuth that panics on error, for program start-up code.
func MustSetupGoAuth(ctx context.Context, api huma.API, opts GoAuthOptions) *GoAuth {
	g, err := SetupGoAuth(ctx, api, opts)
	if err != nil {
		panic(err)
	}
	return g
}

// checkTables parses the goauth and host models with namer and fails when two models share a table: two
// goauth models, or a host model on a goauth table.
func checkTables(namer schema.Namer, goauthModels, hostModels []any) error {
	// Step 1: collect the goauth tables
	owners := map[string]string{}
	var errs []error
	for _, m := range goauthModels {
		s, err := schema.Parse(m, &sync.Map{}, namer)
		if err != nil {
			return fmt.Errorf("goauth: parse %T: %w", m, err)
		}
		if other, ok := owners[s.Table]; ok {
			errs = append(errs, fmt.Errorf("goauth: models %s and %s both map to table %q", other, s.Name, s.Table))
			continue
		}
		owners[s.Table] = s.Name
	}
	// Step 2: no host model may live on a goauth table
	for _, m := range hostModels {
		s, err := schema.Parse(m, &sync.Map{}, namer)
		if err != nil {
			return fmt.Errorf("goauth: parse host model %T: %w", m, err)
		}
		if isGoAuthModel(goauthModels, m) {
			continue
		}
		if owner, ok := owners[s.Table]; ok {
			errs = append(errs, fmt.Errorf("goauth: host model %T maps to table %q, which belongs to goauth's %s "+
				"(rename it with GoAuth.TableNames or GoAuth.TablePrefix, or give the host model its own TableName)", m, s.Table, owner))
		}
	}
	return errors.Join(errs...)
}

// isGoAuthModel reports whether m is one of goauth's own model types.
func isGoAuthModel(goauthModels []any, m any) bool {
	t := reflect.TypeOf(m)
	for _, g := range goauthModels {
		if reflect.TypeOf(g) == t {
			return true
		}
	}
	return false
}

// verifySchema is the MigrateVerify check: every model's table and every column must exist.
func verifySchema(db *gorm.DB, all []any) error {
	var missing []string
	m := db.Migrator()
	for _, model := range all {
		// Step 1: resolve the physical table and columns
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(model); err != nil {
			return fmt.Errorf("goauth: parse %T: %w", model, err)
		}
		// Step 2: the table
		if !m.HasTable(model) {
			missing = append(missing, fmt.Sprintf("table %q", stmt.Schema.Table))
			continue
		}
		// Step 3: its columns
		for _, f := range stmt.Schema.Fields {
			if f.DBName == "" || f.IgnoreMigration {
				continue
			}
			if !m.HasColumn(model, f.DBName) {
				missing = append(missing, fmt.Sprintf("column %q of table %q", f.DBName, stmt.Schema.Table))
			}
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("goauth: the database schema is missing: %s (run your migrations, e.g. db.AutoMigrate(goauth.Models(...)...), "+
		"or set GoAuth.Migration to MigrateAuto)", strings.Join(missing, "; "))
}

// validateMigrationMode rejects unknown migration modes.
func validateMigrationMode(m config.MigrationMode) error {
	switch m {
	case config.MigrateAuto, config.MigrateVerify, config.MigrateOff:
		return nil
	}
	return fmt.Errorf("goauth: unknown GoAuth.Migration mode %d", m)
}
