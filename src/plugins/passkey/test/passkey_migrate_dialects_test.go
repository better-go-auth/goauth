package test

import (
	"context"
	"strings"
	"testing"

	"github.com/better-go-auth/goauth/src/plugins/passkey/models"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestPasskeyMigrateOnEveryDialect: the passkey table, with its credential ID indexes, can be created (and
// migrated again) on SQLite, PostgreSQL and MySQL. MySQL limits an index key to 3072 bytes, which a
// VARCHAR(1024) utf8mb4 column exceeds.
func TestPasskeyMigrateOnEveryDialect(t *testing.T) {
	for _, dbType := range helpers.AllDatabaseTypes {
		t.Run(string(dbType), func(t *testing.T) {
			db := helpers.OpenIsolatedDB(t, dbType, &gorm.Config{})
			// Step 1: create and migrate again (idempotent)
			for i := 0; i < 2; i++ {
				require.NoError(t, models.NewMigrator(db).Migrate(context.Background()))
			}
			require.True(t, db.Migrator().HasIndex(&models.Passkey{}, models.CredentialIDUniqueIndex))

			// Step 2: the longest credential ID the column holds is stored, and a duplicate is rejected
			long := strings.Repeat("a", 768)
			row := func(id string) *models.Passkey {
				return &models.Passkey{ID: id, PublicKey: "pk", UserID: "u1", CredentialID: long, DeviceType: "singleDevice"}
			}
			require.NoError(t, db.Create(row("p1")).Error)
			require.Error(t, db.Create(row("p2")).Error, "the credential ID must be unique")
		})
	}
}
