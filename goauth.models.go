package goauth

import (
	"context"
	"fmt"
	"reflect"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/danielgtaylor/huma/v2"
)

// Models returns every GORM model goauth needs: the core models (user, session, account, verification)
// followed by the models of each given plugin that owns tables (plugin.ModelProvider), each type once, parents
// before children. It is static: no database, no Init, no SetupGoAuth, so an Atlas loader program or the
// host's own db.AutoMigrate can use it directly:
//
//	db.AutoMigrate(goauth.Models(orgPlugin, jwtPlugin)...)
//
// With GORM, names come from the *gorm.DB's NamingStrategy: configure the database with gormstore.Namer (or
// SetupGoAuth with a gormstore.Store) first.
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

// MustSetupGoAuth is SetupGoAuth that panics on error, for program start-up code.
func MustSetupGoAuth(ctx context.Context, api huma.API, opts GoAuthOptions) *GoAuth {
	g, err := SetupGoAuth(ctx, api, opts)
	if err != nil {
		panic(err)
	}
	return g
}

// validateMigrationMode rejects unknown migration modes.
func validateMigrationMode(m config.MigrationMode) error {
	switch m {
	case config.MigrateAuto, config.MigrateVerify, config.MigrateOff:
		return nil
	}
	return fmt.Errorf("goauth: unknown GoAuth.Migration mode %d", m)
}
