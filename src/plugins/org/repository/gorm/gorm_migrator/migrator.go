package gorm_migrator

import (
	"context"
	"fmt"

	"github.com/better-go-auth/goauth/src/common/gormutil"
	"github.com/better-go-auth/goauth/src/models/migration"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	"gorm.io/gorm"
)

// GORMOrgMigrator implements IMigrator for Org module models.
type GORMOrgMigrator struct {
	db *gorm.DB
}

// NewGORMOrgMigrator creates a new GORM migrator for Org module models.
func NewGORMOrgMigrator(db *gorm.DB) migration.IMigrator {
	return &GORMOrgMigrator{db: db}
}

// MemberOrgUserIndex is the unique index on member (organization_id, user_id). It is declared on the
// Member struct tags, so AutoMigrate (and Atlas) create it.
const MemberOrgUserIndex = "idx_member_org_user"

// Migrate runs GORM AutoMigrate on Org models (Organization, Member, Invitation, OrgPermission).
//
// Behavior change from earlier releases: the one-membership-per-(organization, user) unique index used to be
// created by raw SQL that skipped it (and logged an error) when duplicates existed. It now lives on the
// Member struct tags, so AutoMigrate would fail on a database holding duplicate memberships; they are
// checked first and Migrate returns a clear error naming the table, the index and the number of duplicated
// pairs. Delete the extra member rows, then migrate again.
func (m *GORMOrgMigrator) Migrate(_ context.Context) error {
	// Step 1: refuse to create the unique member index over existing duplicates
	if !m.db.Migrator().HasIndex(&models.Member{}, MemberOrgUserIndex) {
		duplicates, table, err := gormutil.CountDuplicates(m.db, &models.Member{}, "OrganizationID", "UserID")
		if err != nil {
			return fmt.Errorf("gorm/migrate-org: %w", err)
		}
		if duplicates > 0 {
			return fmt.Errorf("gorm/migrate-org: table %q holds %d duplicated (organization, user) memberships, so the unique index %q cannot be created; "+
				"delete the extra member rows and migrate again", table, duplicates, MemberOrgUserIndex)
		}
	}
	// Step 2: create or update the tables and their indexes
	err := m.db.AutoMigrate(
		&models.Organization{},
		&models.Member{},
		&models.Invitation{},
		&models.Team{},
		&models.TeamMember{},
		&models.OrganizationRole{},
		// &models.OrgPermission{}, // legacy - use organizationRole instead
	)
	if err != nil {
		return fmt.Errorf("gorm/migrate-org: %w", err)
	}
	// Step 3: has-many constraints live on the child table, so AutoMigrate(&Organization{}) does not create them
	m2 := m.db.Migrator()
	if !m2.HasConstraint(&models.Organization{}, "Sessions") {
		if err := m2.CreateConstraint(&models.Organization{}, "Sessions"); err != nil {
			return fmt.Errorf("gorm/migrate-org: session.activeOrganizationId foreign key: %w", err)
		}
	}
	return nil
}
