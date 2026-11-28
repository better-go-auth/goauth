package core_migration

import (
	"context"
	"fmt"

	"github.com/better-go-auth/goauth/src/common/gormutil"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/models/migration"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// GORMAdminMigrator ensures core tables have admin extensions.
type GORMMigrator struct {
	db *gorm.DB
}

// NewGORMAdminMigrator creates a new GORM migrator for admin plugin models.
func NewGORMAdminMigrator(db *gorm.DB) migration.IMigrator {
	gormutil.RegisterCallbacks(db)
	return &GORMMigrator{db: db}
}

// widenIDs widens `id` columns from legacy 26-char ULID / 36-char UUID to 32-char better-auth IDs.
// It is a no-op on SQLite/Postgres (varchar is unconstrained) and only runs once on MySQL.
func widenIDs(db *gorm.DB) error {
	if db.Dialector.Name() != "mysql" {
		return nil
	}
	m := db.Migrator()
	for _, model := range []any{
		&models.User{}, &models.Session{}, &models.Account{}, &models.Verification{},
	} {
		cols, err := m.ColumnTypes(model)
		if err != nil {
			continue
		}
		idCol := gormutil.Col(db, model, "ID").Name
		for _, col := range cols {
			if col.Name() != idCol {
				continue
			}
			length, _ := col.Length()
			if length > 0 && length < 32 {
				if err := m.AlterColumn(model, "ID"); err != nil {
					return fmt.Errorf("widen id: %w", err)
				}
			}
		}
	}
	return nil
}

// Migrate executes GORM AutoMigrate for User and Session models.
func (m *GORMMigrator) Migrate(_ context.Context) error {
	if err := PrepareLegacyColumns(m.db); err != nil {
		return fmt.Errorf("gorm/migrate-admin: %w", err)
	}
	if err := widenIDs(m.db); err != nil {
		return fmt.Errorf("gorm/migrate-admin: %w", err)
	}
	err := m.db.AutoMigrate(
		&models.User{},
		&models.Session{},
		&models.Account{},
		&models.Verification{},
	)
	if err != nil {
		return fmt.Errorf("gorm/migrate-admin: %w", err)
	}
	if err := dropUserProviderIndex(m.db); err != nil {
		return fmt.Errorf("gorm/migrate-admin: %w", err)
	}
	if err := caseSensitiveTokens(m.db); err != nil {
		return fmt.Errorf("gorm/migrate-admin: %w", err)
	}
	if err := backfillUserNames(m.db); err != nil {
		return fmt.Errorf("gorm/migrate-admin: backfill user names: %w", err)
	}
	return nil
}

// dropUserProviderIndex removes the legacy unique index on account (user_id, provider_id). better-auth has no
// such constraint (a user may link two GitHub identities), so a TypeScript server sharing the database would
// fail inserts it expects to succeed. No-op once dropped.
func dropUserProviderIndex(db *gorm.DB) error {
	m := db.Migrator()
	account := &models.Account{}
	if m.HasIndex(account, "idx_user_provider") {
		if err := m.DropIndex(account, "idx_user_provider"); err != nil {
			return fmt.Errorf("drop account.idx_user_provider: %w", err)
		}
	}
	return nil
}

// caseSensitiveTokens gives session tokens and usernames a binary collation on MySQL, whose default
// collations compare case-insensitively (Postgres and SQLite already compare exactly).
func caseSensitiveTokens(db *gorm.DB) error {
	if db.Dialector.Name() != "mysql" {
		return nil
	}
	// Step 1: resolve the physical table and column names through the schema (naming strategy and overrides apply)
	session, user := &models.Session{}, &models.User{}
	sessionStmt := &gorm.Statement{DB: db}
	if err := sessionStmt.Parse(session); err != nil {
		return fmt.Errorf("parse session: %w", err)
	}
	userStmt := &gorm.Statement{DB: db}
	if err := userStmt.Parse(user); err != nil {
		return fmt.Errorf("parse user: %w", err)
	}
	// Step 2: session tokens
	if err := db.Exec("ALTER TABLE ? MODIFY ? VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL",
		clause.Table{Name: sessionStmt.Schema.Table}, gormutil.Col(db, session, "Token")).Error; err != nil {
		return err
	}
	// Step 3: usernames (nullable); lookups are exact, the username plugin normalizes before querying
	return db.Exec("ALTER TABLE ? MODIFY ? VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL",
		clause.Table{Name: userStmt.Schema.Table}, gormutil.Col(db, user, "Username")).Error
}

// PrepareLegacyColumns renames and merges pre-better-auth columns. It must run before AutoMigrate
// (which would otherwise create the new columns empty) and is a no-op once applied.
func PrepareLegacyColumns(db *gorm.DB) error {
	m := db.Migrator()
	session := &models.Session{}
	if m.HasTable(session) {
		// the first name of each pair is the legacy column of old databases; the target is resolved
		// through the schema so a renamed column keeps working
		tokenCol := gormutil.Col(db, session, "Token").Name
		for _, c := range [][2]string{
			{"active_org_id", gormutil.Col(db, session, "ActiveOrganizationID").Name},
			{"org_role_id", gormutil.Col(db, session, "ActiveOrganizationRole").Name},
			{"active_org_type", gormutil.Col(db, session, "ActiveOrganizationType").Name},
		} {
			if m.HasColumn(session, c[0]) && !m.HasColumn(session, c[1]) {
				if err := m.RenameColumn(session, c[0], c[1]); err != nil {
					return fmt.Errorf("rename session.%s: %w", c[0], err)
				}
			}
		}
		if m.HasColumn(session, "hashed_token") {
			if !m.HasColumn(session, tokenCol) {
				if err := m.RenameColumn(session, "hashed_token", tokenCol); err != nil {
					return fmt.Errorf("rename session.hashed_token: %w", err)
				}
			} else {
				if err := db.Model(session).Where(clause.Eq{Column: clause.Column{Name: tokenCol}, Value: nil}).
					UpdateColumn(tokenCol, gorm.Expr("?", clause.Column{Name: "hashed_token"})).Error; err != nil {
					return fmt.Errorf("merge session.hashed_token: %w", err)
				}
				if err := m.DropColumn(session, "hashed_token"); err != nil {
					return fmt.Errorf("drop session.hashed_token: %w", err)
				}
			}
		}
	}
	// username used to be a plain NOT-unique string column where "no username" was stored as "";
	// it is now nullable + unique (username plugin), so empty values must become NULL before
	// AutoMigrate creates the unique index (otherwise every second user without a username collides)
	if err := nullEmptyUsernames(db); err != nil {
		return err
	}
	// identifier used to be unique; better-auth allows duplicates
	verification := &models.Verification{}
	if m.HasTable(verification) && m.HasIndex(verification, "idx_auth_verifications_identifier") {
		if err := m.DropIndex(verification, "idx_auth_verifications_identifier"); err != nil {
			return fmt.Errorf("drop verification identifier index: %w", err)
		}
	}
	return nil
}

// nullEmptyUsernames rewrites legacy empty-string usernames to NULL. No-op on new databases or once applied.
func nullEmptyUsernames(db *gorm.DB) error {
	m := db.Migrator()
	user := &models.User{}
	usernameCol := gormutil.Col(db, user, "Username")
	if !m.HasTable(user) || !m.HasColumn(user, usernameCol.Name) {
		return nil
	}
	if err := db.Model(user).Where(clause.Eq{Column: usernameCol, Value: ""}).UpdateColumn(usernameCol.Name, nil).Error; err != nil {
		return fmt.Errorf("null empty user.username: %w", err)
	}
	return nil
}

// backfillUserNames fills the better-auth `name` column for users created before it existed.
func backfillUserNames(db *gorm.DB) error {
	var users []models.User
	nameCol := gormutil.Col(db, &models.User{}, "Name")
	return db.Select(gormutil.ColNames(db, &models.User{}, "ID", "FirstName", "LastName", "Name")).
		Where(clause.Or(clause.Eq{Column: nameCol, Value: ""}, clause.Eq{Column: nameCol, Value: nil})).
		FindInBatches(&users, 500, func(tx *gorm.DB, _ int) error {
			for i := range users {
				name := users[i].DisplayNameOrFull()
				if name == "" {
					continue
				}
				if err := tx.Model(&models.User{}).Where(&models.User{Base: models.Base{ID: users[i].ID}}, "ID").UpdateColumn("Name", name).Error; err != nil {
					return err
				}
			}
			return nil
		}).Error
}
