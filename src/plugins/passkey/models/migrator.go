package models

import (
	"context"
	"fmt"

	"github.com/better-go-auth/goauth/src/common/gormutil"
	"github.com/better-go-auth/goauth/src/models/migration"
	"gorm.io/gorm"
)

type passkeyMigrator struct {
	db *gorm.DB
}

// NewMigrator returns the IMigrator creating the passkey plugin's `passkey` table.
func NewMigrator(db *gorm.DB) migration.IMigrator {
	return &passkeyMigrator{db: db}
}

// Migrate creates or updates the passkey table.
//
// The unique credential ID index (CredentialIDUniqueIndex) is declared on the Passkey struct tag, so
// AutoMigrate (and Atlas) create it. Behavior change from earlier releases: a database that already holds
// duplicate credential IDs used to boot with the index skipped and an error logged; AutoMigrate would now
// fail creating it, so the duplicates are checked first and Migrate returns a clear error naming the table,
// the index and the number of duplicated credential IDs. Delete the extra passkey rows, then migrate again.
func (m *passkeyMigrator) Migrate(ctx context.Context) error {
	if m.db == nil {
		return nil
	}
	db := m.db.WithContext(ctx)
	// Step 1: refuse to create the unique index over existing duplicates
	if !db.Migrator().HasIndex(&Passkey{}, CredentialIDUniqueIndex) {
		duplicates, table, err := gormutil.CountDuplicates(db, &Passkey{}, "CredentialID")
		if err != nil {
			return fmt.Errorf("passkey: %w", err)
		}
		if duplicates > 0 {
			return fmt.Errorf("passkey: table %q holds %d duplicated credential IDs, so the unique index %q cannot be created; "+
				"delete the extra passkey rows and migrate again", table, duplicates, CredentialIDUniqueIndex)
		}
	}
	// Step 2: create or update the table and its indexes
	if err := db.AutoMigrate(&Passkey{}); err != nil {
		return fmt.Errorf("passkey: migrate passkey table: %w", err)
	}
	return nil
}
