// Package gormorg provides GORM implementations for org-domain repositories.
package gormorg

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/better-go-auth/goauth/src/common/gormutil"
	coremodels "github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	orgrepo "github.com/better-go-auth/goauth/src/plugins/org/repository"
)

// OrgRepo implements orgrepo.IOrgRepo using GORM.
type OrgRepo struct {
	db *gorm.DB
}

// NewOrgRepo creates a new GORM-backed OrgRepo.
func NewOrgRepo(db *gorm.DB) orgrepo.IOrgRepo {
	return &OrgRepo{db: db}
}

func (r *OrgRepo) CreateOrg(ctx context.Context, org *models.Organization) (*models.Organization, error) {
	if org.ID == "" {
		org.ID = coremodels.NewID()
	}
	if err := getDB(ctx, r.db).Create(org).Error; err != nil {
		return nil, fmt.Errorf("gorm/org: create: %w", err)
	}
	return org, nil
}

func (r *OrgRepo) GetOrgByID(ctx context.Context, id string) (*models.Organization, error) {
	var org models.Organization
	err := getDB(ctx, r.db).Where(orgByID(id), "ID").Take(&org).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("gorm/org: not found")
		}
		return nil, fmt.Errorf("gorm/org: get by id: %w", err)
	}
	return &org, nil
}

func (r *OrgRepo) GetOrgBySlug(ctx context.Context, slug string) (*models.Organization, error) {
	var org models.Organization
	err := getDB(ctx, r.db).Where(&models.Organization{Slug: slug}, "Slug").Take(&org).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("gorm/org: not found")
		}
		return nil, fmt.Errorf("gorm/org: get by slug: %w", err)
	}
	return &org, nil
}

func (r *OrgRepo) UpdateOrg(ctx context.Context, id string, data map[string]interface{}) (*models.Organization, error) {
	result := getDB(ctx, r.db).
		Model(&models.Organization{}).
		Where(orgByID(id), "ID").
		Updates(data)
	if result.Error != nil {
		return nil, fmt.Errorf("gorm/org: update: %w", result.Error)
	}
	return r.GetOrgByID(ctx, id)
}

func (r *OrgRepo) DeleteOrg(ctx context.Context, id string) error {
	db := getDB(ctx, r.db)
	return db.Transaction(func(tx *gorm.DB) error {
		// Step 0: sessions that have the organization (or one of its teams) active lose it. There is no
		// session -> organization foreign key, so the database does not do this (SET NULL) any more. Cached
		// copies in secondary storage are cleared by the service through the session manager.
		clearActive := map[string]any{"ActiveOrganizationID": nil, "ActiveOrganizationRole": nil, "ActiveOrganizationType": nil, "ActiveTeamID": nil}
		if err := tx.Model(&coremodels.Session{}).
			Where(&coremodels.Session{ActiveOrganizationID: &id}, "ActiveOrganizationID").
			Updates(clearActive).Error; err != nil {
			return fmt.Errorf("gorm/org: clear active organization on sessions: %w", err)
		}
		// Step 1: team members of the organization's teams, then the teams (no reliance on DB cascades,
		// which are off on SQLite without foreign_keys and on schemas created by other tools)
		if tx.Migrator().HasTable(&models.TeamMember{}) && tx.Migrator().HasTable(&models.Team{}) {
			teamIDs := tx.Session(&gorm.Session{NewDB: true}).
				Model(&models.Team{}).
				Select(gormutil.Col(r.db, &models.Team{}, "ID").Name).
				Where(&models.Team{OrganizationID: id}, "OrganizationID")
			// sessions whose active team belongs to the organization (whatever their active organization is)
			if err := tx.Model(&coremodels.Session{}).
				Where(clause.Expr{SQL: "? IN (?)", Vars: []any{gormutil.Col(r.db, &coremodels.Session{}, "ActiveTeamID"), teamIDs}}).
				Updates(map[string]any{"ActiveTeamID": nil}).Error; err != nil {
				return fmt.Errorf("gorm/org: clear active team on sessions: %w", err)
			}
			if err := tx.Where(clause.Expr{SQL: "? IN (?)", Vars: []any{gormutil.Col(r.db, &models.TeamMember{}, "TeamID"), teamIDs}}).
				Delete(&models.TeamMember{}).Error; err != nil {
				return fmt.Errorf("gorm/org: delete team members: %w", err)
			}
			if err := tx.Where(&models.Team{OrganizationID: id}, "OrganizationID").Delete(&models.Team{}).Error; err != nil {
				return fmt.Errorf("gorm/org: delete teams: %w", err)
			}
		}
		// Step 2: dynamic roles
		if tx.Migrator().HasTable(&models.OrganizationRole{}) {
			if err := tx.Where(&models.OrganizationRole{OrganizationID: id}, "OrganizationID").Delete(&models.OrganizationRole{}).Error; err != nil {
				return fmt.Errorf("gorm/org: delete roles: %w", err)
			}
		}
		// Step 3: members, invitations and the organization itself
		if err := tx.Where(&models.Member{OrganizationID: id}, "OrganizationID").Delete(&models.Member{}).Error; err != nil {
			return fmt.Errorf("gorm/org: delete members: %w", err)
		}
		if err := tx.Where(&models.Invitation{OrganizationID: id}, "OrganizationID").Delete(&models.Invitation{}).Error; err != nil {
			return fmt.Errorf("gorm/org: delete invitations: %w", err)
		}
		if err := tx.Where(orgByID(id), "ID").Delete(&models.Organization{}).Error; err != nil {
			return fmt.Errorf("gorm/org: delete: %w", err)
		}
		return nil
	})
}

func (r *OrgRepo) ListOrgsByUserID(ctx context.Context, userID string) ([]models.Organization, error) {
	var orgs []models.Organization
	db := getDB(ctx, r.db)
	memberOrgIDs := db.Session(&gorm.Session{NewDB: true}).
		Model(&models.Member{}).
		Select(gormutil.Col(r.db, &models.Member{}, "OrganizationID").Name).
		Where(&models.Member{UserID: userID}, "UserID")
	err := db.
		Where(clause.Expr{SQL: "? IN (?)", Vars: []any{gormutil.Col(r.db, &models.Organization{}, "ID"), memberOrgIDs}}).
		Find(&orgs).Error
	if err != nil {
		return nil, fmt.Errorf("gorm/org: list by user id: %w", err)
	}
	return orgs, nil
}

func (r *OrgRepo) ListAllOrgs(ctx context.Context, status *models.OrgStatus, pagi models.Pagination) ([]models.Organization, int64, error) {
	return r.SearchAllOrgs(ctx, status, "", pagi)
}

func (r *OrgRepo) SearchAllOrgs(ctx context.Context, status *models.OrgStatus, query string, pagi models.Pagination) ([]models.Organization, int64, error) {
	var orgs []models.Organization
	var total int64

	org := &models.Organization{}
	q := getDB(ctx, r.db).Model(org)
	if status != nil {
		q = q.Where(&models.Organization{Status: *status}, "Status")
	}
	if trimmed := strings.TrimSpace(query); trimmed != "" {
		pattern := "%" + trimmed + "%"
		q = q.Where(clause.Or(
			gormutil.ILike(r.db, org, "Name", pattern),
			gormutil.ILike(r.db, org, "Slug", pattern),
		))
	}
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("gorm/org: list all count: %w", err)
	}
	sortBy, ok := orgSortFields[pagi.SortBy]
	if !ok {
		sortBy = "CreatedAt"
	}
	limit := pagi.Limit
	if limit <= 0 {
		limit = 50
	}
	if err := q.Order(gormutil.OrderBy(r.db, org, sortBy, pagi.SortDir != "asc")).
		Limit(limit).
		Offset(pagi.Offset).
		Find(&orgs).Error; err != nil {
		return nil, 0, fmt.Errorf("gorm/org: list all: %w", err)
	}
	return orgs, total, nil
}

// orgSortFields allowlists sortable API names and maps them to Go fields.
var orgSortFields = map[string]string{
	"createdAt": "CreatedAt", "created_at": "CreatedAt",
	"updatedAt": "UpdatedAt", "updated_at": "UpdatedAt",
	"name": "Name", "slug": "Slug", "status": "Status",
}

var _ orgrepo.IOrgRowLocker = (*OrgRepo)(nil)

// LockOrganization locks the organization row for the rest of the transaction in ctx (SELECT ... FOR
// UPDATE; GORM's SQLite dialect drops the clause, SQLite serializes writers anyway). Outside a transaction
// it only reads the row.
func (r *OrgRepo) LockOrganization(ctx context.Context, orgID string) error {
	var org models.Organization
	err := getDB(ctx, r.db).Clauses(clause.Locking{Strength: "UPDATE"}).
		Select(gormutil.Col(r.db, &models.Organization{}, "ID").Name).
		Where(orgByID(orgID), "ID").Take(&org).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("gorm/org: lock: not found")
		}
		return fmt.Errorf("gorm/org: lock: %w", err)
	}
	return nil
}

// LockUser locks the user row for the rest of the transaction in ctx (see LockOrganization).
func (r *OrgRepo) LockUser(ctx context.Context, userID string) error {
	var user coremodels.User
	err := getDB(ctx, r.db).Clauses(clause.Locking{Strength: "UPDATE"}).
		Select(gormutil.Col(r.db, &coremodels.User{}, "ID").Name).
		Where(&coremodels.User{Base: coremodels.Base{ID: userID}}, "ID").Take(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("gorm/org: lock user: not found")
		}
		return fmt.Errorf("gorm/org: lock user: %w", err)
	}
	return nil
}

func orgByID(id string) *models.Organization {
	return &models.Organization{Base: coremodels.Base{ID: id}}
}
