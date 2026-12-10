// Package gormstore is goauth's GORM storage backend (storage.Store).
//
//	db, _ := gorm.Open(sqlite.Open("auth.db"), &gorm.Config{})
//	auth, err := goauth.SetupGoAuth(ctx, api, goauth.GoAuthOptions{
//		AuthConfig: cfg,
//		Store:      gormstore.New(db),
//	})
//
// It installs goauth's table naming on the *gorm.DB, registers goauth's GORM callbacks, and provides the core
// repositories, the transaction manager, the core migrator and the repositories of the plugins that own
// tables (two-factor, passkey, jwt).
package gormstore

import (
	"context"
	"errors"

	"github.com/better-go-auth/goauth/src/app/repository/gormauth"
	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/common/gormutil"
	"github.com/better-go-auth/goauth/src/common/interfaces"
	"github.com/better-go-auth/goauth/src/common/naming"
	"github.com/better-go-auth/goauth/src/models/migration"
	core_migration "github.com/better-go-auth/goauth/src/models/migration/core-migration"
	jwtrepo "github.com/better-go-auth/goauth/src/plugins/jwt/repository"
	pkrepo "github.com/better-go-auth/goauth/src/plugins/passkey/repository"
	tfrepo "github.com/better-go-auth/goauth/src/plugins/two-factor/repository"
	"github.com/better-go-auth/goauth/src/storage"
	"gorm.io/gorm"
)

// Store is the GORM storage backend. Create it with New.
type Store struct {
	db         *gorm.DB
	hostModels []any

	// set by Bind
	bound    bool
	models   []any
	repos    repo_interfaces.IAuthRepos
	tx       interfaces.ITransactionManager
	migrator migration.IMigrator
}

// Compile-time checks: the Store is a storage backend, verifies schemas and serves the table-owning plugins.
var (
	_ storage.Store          = (*Store)(nil)
	_ storage.SchemaVerifier = (*Store)(nil)
	_ tfrepo.Provider        = (*Store)(nil)
	_ pkrepo.Provider        = (*Store)(nil)
	_ jwtrepo.Provider       = (*Store)(nil)
)

// Option configures a Store.
type Option func(*Store)

// WithHostModels lists the host application's own GORM models (pointers). Bind fails when one of them maps to a
// table that belongs to goauth (e.g. a host User on the "user" table under SingularTable naming), so a
// collision is reported at start-up instead of corrupting data.
func WithHostModels(models ...any) Option {
	return func(s *Store) { s.hostModels = append(s.hostModels, models...) }
}

// New returns a GORM storage backend on db.
func New(db *gorm.DB, opts ...Option) *Store {
	s := &Store{db: db}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// DB returns the underlying *gorm.DB, for GORM-only helpers such as org.NewWithGorm or admin.NewWithGorm.
func (s *Store) DB() *gorm.DB { return s.db }

// Bind prepares the *gorm.DB for goauth and builds the repositories.
func (s *Store) Bind(_ context.Context, env storage.Env) error {
	if s == nil || s.db == nil {
		return errors.New("goauth: gormstore: a *gorm.DB is required")
	}
	// Step 1: goauth wraps the host's NamingStrategy instead of replacing it: host models keep the host's names,
	// goauth's models get theirs from the configured preset. This must happen before the host (or goauth)
	// parses any goauth model on this *gorm.DB, because GORM caches each model's schema per database.
	namer, err := naming.Install(s.db, env.Config.GoAuth.NamingConfig())
	if err != nil {
		return err
	}
	// Step 2: refuse two goauth models on one table and host models on a goauth table
	if err := checkTables(namer, env.Models, s.hostModels); err != nil {
		return err
	}
	// Step 3: goauth's GORM callbacks (applied once per *gorm.DB)
	gormutil.RegisterCallbacks(s.db)

	// Step 4: core repositories, transactions and the core migrator on this database
	var repoOpts []gormauth.RepoOption
	if env.GenerateID != nil {
		repoOpts = append(repoOpts, gormauth.WithGenerateID(env.GenerateID))
	}
	s.models = env.Models
	s.repos = gormauth.NewAuthRepos(s.db, repoOpts...)
	s.tx = gormutil.NewGormTxManager(s.db)
	s.migrator = core_migration.NewGORMAdminMigrator(s.db)
	s.bound = true
	return nil
}

// Repositories returns the GORM core repositories (nil before Bind).
func (s *Store) Repositories() repo_interfaces.IAuthRepos { return s.repos }

// TxManager returns the GORM transaction manager (nil before Bind).
func (s *Store) TxManager() interfaces.ITransactionManager { return s.tx }

// Migrator returns the core GORM migrator (nil before Bind).
func (s *Store) Migrator() migration.IMigrator { return s.migrator }

// VerifySchema is the MigrateVerify check: every bound model's table and every column must exist.
func (s *Store) VerifySchema(_ context.Context) error {
	if !s.bound {
		return errors.New("goauth: gormstore: VerifySchema called before Bind")
	}
	return verifySchema(s.db, s.models)
}

// TwoFactorRepo returns the GORM repository of the two-factor plugin's table.
func (s *Store) TwoFactorRepo() tfrepo.ITwoFactorRepo { return tfrepo.NewGormRepo(s.db) }

// PasskeyRepo returns the GORM repository of the passkey plugin's table.
func (s *Store) PasskeyRepo() pkrepo.IPasskeyRepo { return pkrepo.NewGormPasskeyRepo(s.db) }

// JwksRepo returns the GORM repository of the jwt plugin's jwks table.
func (s *Store) JwksRepo() jwtrepo.IJwksRepo { return jwtrepo.NewGormJwksRepo(s.db) }
