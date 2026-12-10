// Package storage defines the database-agnostic storage backend goauth runs on.
//
// goauth itself never talks to a database driver or ORM: SetupGoAuth binds the configured Store and from then
// on reads and writes only through the repositories, transaction manager and migrator the Store returns.
// Plugins that own tables (two-factor, passkey, jwt, ...) look up their repository on the Store through a small
// provider interface declared in the plugin's repository package, so a backend supports a plugin simply by
// implementing that interface.
//
// The GORM backend lives in storage/gormstore; other backends (database/sql, MongoDB, in-memory, ...) implement
// the same interfaces.
package storage

import (
	"context"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/common/interfaces"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models/migration"
)

// Env is what SetupGoAuth hands a Store when it binds it.
type Env struct {
	// Config is the resolved goauth configuration (naming, migration mode, ...).
	Config config.AuthConfig
	// Models lists goauth's core models followed by the models of every installed plugin that owns tables.
	Models []any
	// GenerateID creates the primary keys of new rows (Advanced.Database.GenerateID / IDFormat).
	GenerateID func() string
}

// Store is a storage backend for goauth.
//
// SetupGoAuth calls Bind exactly once, before anything else touches the database, and only then calls the
// getters. Implementations prepare the connection in Bind (naming, callbacks, collision checks, ...).
type Store interface {
	// Bind prepares the backend for the given configuration and models.
	Bind(ctx context.Context, env Env) error
	// Repositories returns the core repositories (user, session, account, verification).
	Repositories() repo_interfaces.IAuthRepos
	// TxManager returns the transaction manager; nil means the backend has no transactions.
	TxManager() interfaces.ITransactionManager
	// Migrator returns the migrator of the core tables; nil means the backend has nothing to migrate.
	Migrator() migration.IMigrator
}

// SchemaVerifier is implemented by a Store that can check the database schema without changing it.
// SetupGoAuth uses it in MigrateVerify mode; a Store without it skips the check.
type SchemaVerifier interface {
	// VerifySchema fails when a table or column of one of the bound models is missing.
	VerifySchema(ctx context.Context) error
}
