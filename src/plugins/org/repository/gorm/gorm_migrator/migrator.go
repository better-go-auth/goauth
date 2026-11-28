package gorm_migrator

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/better-go-auth/goauth/src/models/migration"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// GORMOrgMigrator implements IMigrator for Org module models.
type GORMOrgMigrator struct {
	db *gorm.DB
}

// NewGORMOrgMigrator creates a new GORM migrator for Org module models.
func NewGORMOrgMigrator(db *gorm.DB) migration.IMigrator {
	return &GORMOrgMigrator{db: db}
}

// Migrate runs GORM AutoMigrate on Org models (Organization, Member, Invitation, OrgPermission).
func (m *GORMOrgMigrator) Migrate(_ context.Context) error {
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
	// has-many constraints live on the child table, so AutoMigrate(&Organization{}) does not create them
	m2 := m.db.Migrator()
	if !m2.HasConstraint(&models.Organization{}, "Sessions") {
		if err := m2.CreateConstraint(&models.Organization{}, "Sessions"); err != nil {
			return fmt.Errorf("gorm/migrate-org: session.activeOrganizationId foreign key: %w", err)
		}
	}
	// one membership per (organization, user): concurrent invitation accepts cannot both insert
	if err := ensureMemberUniqueIndex(m.db); err != nil {
		return fmt.Errorf("gorm/migrate-org: %w", err)
	}
	return nil
}

// MemberOrgUserIndex is the unique index on member (organization_id, user_id).
const MemberOrgUserIndex = "idx_member_org_user"

// ensureMemberUniqueIndex creates the unique (organization_id, user_id) index on the member table
// (SQLite, Postgres and MySQL share the CREATE UNIQUE INDEX syntax). It is created here rather than through a
// struct tag so that a database that already holds duplicate memberships keeps booting: in that case nothing
// is deleted, the index is skipped and an error is logged naming the duplicates to clean up (the service's
// own membership checks still apply). The next migration run creates the index once the duplicates are gone.
func ensureMemberUniqueIndex(db *gorm.DB) error {
	// Step 1: nothing to do once the index exists
	mig := db.Migrator()
	member := &models.Member{}
	if mig.HasIndex(member, MemberOrgUserIndex) {
		return nil
	}
	// Step 2: resolve the physical table and column names (naming strategy and overrides apply)
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(member); err != nil {
		return fmt.Errorf("parse member: %w", err)
	}
	table := clause.Table{Name: stmt.Schema.Table}
	orgCol := clause.Column{Name: stmt.Schema.LookUpField("OrganizationID").DBName}
	userCol := clause.Column{Name: stmt.Schema.LookUpField("UserID").DBName}
	// Step 3: refuse (without failing the migration) while duplicate memberships exist
	var duplicates int64
	if err := db.Raw("SELECT COUNT(*) FROM (SELECT ?, ? FROM ? GROUP BY ?, ? HAVING COUNT(*) > 1) dup",
		orgCol, userCol, table, orgCol, userCol).Scan(&duplicates).Error; err != nil {
		return fmt.Errorf("count duplicate members: %w", err)
	}
	if duplicates > 0 {
		slog.Error("gorm/migrate-org: duplicate (organization, user) memberships found; the unique member index was NOT created. "+
			"Delete the extra member rows, then restart to create it",
			"table", stmt.Schema.Table, "index", MemberOrgUserIndex, "duplicatePairs", duplicates)
		return nil
	}
	// Step 4: create the index
	if err := db.Exec("CREATE UNIQUE INDEX ? ON ? (?, ?)", clause.Column{Name: MemberOrgUserIndex}, table, orgCol, userCol).Error; err != nil {
		return fmt.Errorf("create %s: %w", MemberOrgUserIndex, err)
	}
	return nil
}
