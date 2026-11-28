package models

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/better-go-auth/goauth/src/models/migration"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// CredentialIDUniqueIndex is the unique index on passkey.credential_id (WebAuthn: a credential ID is
// registered once).
const CredentialIDUniqueIndex = "idx_passkey_credential_id_unique"

type passkeyMigrator struct {
	db *gorm.DB
}

// NewMigrator returns the IMigrator creating the passkey plugin's `passkey` table.
func NewMigrator(db *gorm.DB) migration.IMigrator {
	return &passkeyMigrator{db: db}
}

// Migrate creates or updates the passkey table.
func (m *passkeyMigrator) Migrate(ctx context.Context) error {
	if m.db == nil {
		return nil
	}
	if err := m.db.WithContext(ctx).AutoMigrate(&Passkey{}); err != nil {
		return fmt.Errorf("passkey: migrate passkey table: %w", err)
	}
	// one row per credential ID, so a second registration of the same credential cannot shadow the first
	if err := ensureCredentialUniqueIndex(m.db.WithContext(ctx)); err != nil {
		return fmt.Errorf("passkey: %w", err)
	}
	return nil
}

// ensureCredentialUniqueIndex creates the unique credential_id index (SQLite, Postgres and MySQL share the
// CREATE UNIQUE INDEX syntax). It is created here rather than through a struct tag so that a database that
// already holds duplicate credential IDs keeps booting: nothing is deleted, the index is skipped and an
// error is logged. The next migration run creates it once the duplicates are gone; the service's own
// pre-check still refuses new duplicates.
func ensureCredentialUniqueIndex(db *gorm.DB) error {
	// Step 1: nothing to do once the index exists
	if db.Migrator().HasIndex(&Passkey{}, CredentialIDUniqueIndex) {
		return nil
	}
	// Step 2: resolve the physical table and column names (naming strategy applies)
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(&Passkey{}); err != nil {
		return fmt.Errorf("parse passkey: %w", err)
	}
	table := clause.Table{Name: stmt.Schema.Table}
	col := clause.Column{Name: stmt.Schema.LookUpField("CredentialID").DBName}
	// Step 3: refuse (without failing the migration) while duplicate credential IDs exist
	var duplicates int64
	if err := db.Raw("SELECT COUNT(*) FROM (SELECT ? FROM ? GROUP BY ? HAVING COUNT(*) > 1) dup", col, table, col).Scan(&duplicates).Error; err != nil {
		return fmt.Errorf("count duplicate credential IDs: %w", err)
	}
	if duplicates > 0 {
		slog.Error("passkey: duplicate credential IDs found; the unique credential_id index was NOT created. "+
			"Delete the extra passkey rows, then restart to create it",
			"table", stmt.Schema.Table, "index", CredentialIDUniqueIndex, "duplicateCredentialIDs", duplicates)
		return nil
	}
	// Step 4: create the index
	if err := db.Exec("CREATE UNIQUE INDEX ? ON ? (?)", clause.Column{Name: CredentialIDUniqueIndex}, table, col).Error; err != nil {
		return fmt.Errorf("create %s: %w", CredentialIDUniqueIndex, err)
	}
	return nil
}
