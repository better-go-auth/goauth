package gormauth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	loc_errors "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/dtos"
	"github.com/better-go-auth/goauth/src/common/gormutil"
	"github.com/better-go-auth/goauth/src/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// UserRepo implements repoimpl.IUserRepo using GORM.
type UserRepo struct {
	db         *gorm.DB
	generateID func() string
}

// NewUserRepo creates a new GORM-backed UserRepo.
func NewUserRepo(db *gorm.DB, opts ...RepoOption) repo_interfaces.IUserRepo {
	cfg := &RepoConfig{}
	for _, o := range opts {
		o(cfg)
	}
	return &UserRepo{db: db, generateID: cfg.GenerateID}
}

func (r *UserRepo) newID() string {
	if r.generateID != nil {
		return r.generateID()
	}
	return models.NewID()
}

func (r *UserRepo) CreateUser(ctx context.Context, user *models.User) (*models.User, error) {
	// Step 1: Generate ID if not already provided
	if user.ID == "" {
		user.ID = r.newID()
	}
	// Step 2: Prepare save (normalize email and set display name)
	user.PrepareSave()
	// Step 3: Insert user record
	if err := gormutil.GetDB(ctx, r.db).Create(user).Error; err != nil {
		// a concurrent sign-up took the username between the availability check and this insert
		if r.usernameViolation(err, user.Username) {
			return nil, fmt.Errorf("gorm/user: create: %w: %w", loc_errors.ErrUsernameTaken, err)
		}
		return nil, fmt.Errorf("gorm/user: create: %w", err)
	}
	return user, nil
}

func (r *UserRepo) FindUserByID(ctx context.Context, id string) (*models.User, error) {
	var user models.User
	// Step 1: Query user by primary key and exclude soft-deleted records
	err := gormutil.GetDB(ctx, r.db).
		Where(userByID(id), "ID").
		Where(r.live()).
		Take(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, loc_errors.NotFoundErr("gorm/user: not found")
		}
		return nil, fmt.Errorf("gorm/user: get by id: %w", err)
	}
	return &user, nil
}

func (r *UserRepo) FindUserByEmail(ctx context.Context, email string) (*models.User, error) {
	var user models.User
	// Step 1: Query user by case-insensitive email and exclude soft-deleted records
	err := gormutil.GetDB(ctx, r.db).
		Where(gormutil.IEq(r.db, &models.User{}, "Email", email)).
		Where(r.live()).
		Take(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, loc_errors.NotFoundErr("gorm/user: not found")
		}
		return nil, fmt.Errorf("gorm/user: get by email: %w", err)
	}
	return &user, nil
}

// FindUserByPhoneNumber looks up a live user by its exact phone number (phone-number plugin).
func (r *UserRepo) FindUserByPhoneNumber(ctx context.Context, phoneNumber string) (*models.User, error) {
	var user models.User
	if phoneNumber == "" {
		return nil, loc_errors.NotFoundErr("gorm/user: not found")
	}
	// Step 1: Query by phone number and exclude soft-deleted records
	err := gormutil.GetDB(ctx, r.db).
		Where(&models.User{UserDto: models.UserDto{PhoneNumber: &phoneNumber}}, "PhoneNumber").
		Where(r.live()).
		Take(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, loc_errors.NotFoundErr("gorm/user: not found")
		}
		return nil, fmt.Errorf("gorm/user: get by phone number: %w", err)
	}
	return &user, nil
}

// FindUserByUsername looks up a live user by its exact (already normalized) username (username plugin).
func (r *UserRepo) FindUserByUsername(ctx context.Context, username string) (*models.User, error) {
	var user models.User
	if username == "" {
		return nil, loc_errors.NotFoundErr("gorm/user: not found")
	}
	// Step 1: Query by username and exclude soft-deleted records
	err := gormutil.GetDB(ctx, r.db).
		Where(&models.User{UserDto: models.UserDto{Username: &username}}, "Username").
		Where(r.live()).
		Take(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, loc_errors.NotFoundErr("gorm/user: not found")
		}
		return nil, fmt.Errorf("gorm/user: get by username: %w", err)
	}
	return &user, nil
}

// live is the "not soft-deleted" condition (deleted_at IS NULL), resolved through the model's column mapping.
func (r *UserRepo) live() clause.Expression {
	return clause.Eq{Column: gormutil.Col(r.db, &models.User{}, "DeletedAt"), Value: nil}
}

// UpdateUser applies data to the live user id and returns the stored row. A missing or soft-deleted user is
// a NotFoundErr (a tombstone must not be updated back to life).
func (r *UserRepo) UpdateUser(ctx context.Context, id string, data map[string]interface{}) (*models.User, error) {
	conn := gormutil.GetDB(ctx, r.db)
	// Step 0: emails are stored trimmed and lowercased, like CreateUser and the memory repository
	data = normalizeEmailUpdate(data)
	// Step 1: update the live row (an empty update map is just a lookup)
	if len(data) > 0 {
		result := conn.Model(&models.User{}).
			Where(userByID(id), "ID").
			Where(r.live()).
			Updates(data)
		if result.Error != nil {
			// the username moved to another user between the availability check and this update
			if r.usernameViolation(result.Error, usernameOf(data["Username"])) {
				return nil, fmt.Errorf("gorm/user: update: %w: %w", loc_errors.ErrUsernameTaken, result.Error)
			}
			return nil, fmt.Errorf("gorm/user: update: %w", result.Error)
		}
		// Step 2: nothing matched → not found (MySQL also reports 0 for a no-op update, so the reload below
		// decides; it only finds live rows)
		if result.RowsAffected == 0 {
			var n int64
			if err := conn.Model(&models.User{}).Where(userByID(id), "ID").Where(r.live()).Count(&n).Error; err != nil {
				return nil, fmt.Errorf("gorm/user: update: %w", err)
			}
			if n == 0 {
				return nil, loc_errors.NotFoundErr("gorm/user: not found")
			}
		}
	}
	// Step 3: reload the updated record
	var user models.User
	if err := conn.Where(userByID(id), "ID").Where(r.live()).Take(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, loc_errors.NotFoundErr("gorm/user: not found")
		}
		return nil, fmt.Errorf("gorm/user: reload after update: %w", err)
	}
	return &user, nil
}

// usernameViolation reports whether err is the unique username index rejecting a write of username. The
// driver message names the index; with GORM's TranslateError the driver text is gone (a bare ErrDuplicatedKey),
// so the answer is then "another live user owns the username", looked up on the base connection (the failed
// statement may have aborted the surrounding transaction).
func (r *UserRepo) usernameViolation(err error, username *string) bool {
	if gormutil.IsUniqueViolationOn(r.db, &models.User{}, "Username", err) {
		return true
	}
	if username == nil || *username == "" || !errors.Is(err, gorm.ErrDuplicatedKey) || strings.Contains(err.Error(), "constraint") {
		return false
	}
	var n int64
	owned := r.db.Model(&models.User{}).Where(userByUsername(*username), "Username").Where(r.live()).Count(&n)
	return owned.Error == nil && n > 0
}

// usernameOf reads the username of an update map value (*string or string).
func usernameOf(v any) *string {
	switch u := v.(type) {
	case *string:
		return u
	case string:
		return &u
	}
	return nil
}

// normalizeEmailUpdate returns data with a string "Email" value trimmed and lowercased (the caller's map is
// not modified).
func normalizeEmailUpdate(data map[string]interface{}) map[string]interface{} {
	email, ok := data["Email"].(string)
	if !ok {
		return data
	}
	out := make(map[string]interface{}, len(data))
	for k, v := range data {
		out[k] = v
	}
	out["Email"] = strings.ToLower(strings.TrimSpace(email))
	return out
}

// DeleteUser hard-deletes the user row after its sessions and accounts (better-auth's cascade), in one
// transaction so the foreign keys from session/account never point at a missing user.
func (r *UserRepo) DeleteUser(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	err := gormutil.GetDB(ctx, r.db).Transaction(func(tx *gorm.DB) error {
		// Step 1: sessions of the user (and sessions where the user impersonates someone)
		if err := tx.Where(&models.Session{UserID: id}, "UserID").Delete(&models.Session{}).Error; err != nil {
			return err
		}
		if err := tx.Where(&models.Session{ImpersonatedBy: &id}, "ImpersonatedBy").Delete(&models.Session{}).Error; err != nil {
			return err
		}
		// Step 2: linked accounts
		if err := tx.Where(&models.Account{UserID: id}, "UserID").Delete(&models.Account{}).Error; err != nil {
			return err
		}
		// Step 3: the user row itself
		return tx.Where(userByID(id), "ID").Delete(&models.User{}).Error
	})
	if err != nil {
		return fmt.Errorf("gorm/user: delete: %w", err)
	}
	return nil
}

// SoftDeleteUser keeps the row as a tombstone: deletedAt is set and the unique columns are released.
func (r *UserRepo) SoftDeleteUser(ctx context.Context, id string) error {
	now := models.TimeNow()
	tombstoneEmail := models.AnonymizeEmail(id, now)
	result := gormutil.GetDB(ctx, r.db).
		Model(&models.User{}).
		Where(userByID(id), "ID").
		Where(r.live()).
		Updates(map[string]interface{}{
			"DeletedAt": now,
			"Email":     tombstoneEmail,
			// release the unique phone number so it can be registered again
			"PhoneNumber": nil,
			// release the unique username too (username plugin)
			"Username": nil,
		})
	if result.Error != nil {
		return fmt.Errorf("gorm/user: soft delete: %w", result.Error)
	}
	// an unknown or already deleted user is not found (the tombstone email must not be overwritten)
	if result.RowsAffected == 0 {
		return loc_errors.NotFoundErr("gorm/user: not found")
	}
	return nil
}

func (r *UserRepo) ListUsers(ctx context.Context, filter repo_interfaces.UserFilter, pagi dtos.PaginationInput) ([]models.User, int64, error) {
	user := &models.User{}
	// Step 1: Build base query excluding soft-deleted records
	query := gormutil.GetDB(ctx, r.db).Model(user).Where(r.live())

	if filter.Email != nil {
		query = query.Where(gormutil.ILike(r.db, user, "Email", "%"+*filter.Email+"%"))
	}
	if filter.Role != nil {
		query = query.Where(clause.Eq{Column: gormutil.Col(r.db, user, "Role"), Value: *filter.Role})
	}
	if filter.Banned != nil {
		query = query.Where(clause.Eq{Column: gormutil.Col(r.db, user, "Banned"), Value: *filter.Banned})
	}
	if filter.SearchField != nil && filter.SearchValue != nil {
		field, ok := repo_interfaces.UserListField(*filter.SearchField)
		if !ok {
			return nil, 0, fmt.Errorf("gorm/user: invalid search field")
		}
		query = query.Where(gormutil.ILike(r.db, user, field, "%"+*filter.SearchValue+"%"))
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("gorm/user: count: %w", err)
	}

	sortBy := "CreatedAt"
	if pagi.SortBy != "" {
		field, ok := repo_interfaces.UserListField(pagi.SortBy)
		if !ok {
			return nil, 0, fmt.Errorf("gorm/user: invalid sort field")
		}
		sortBy = field
	}

	limit := 20
	if pagi.Limit > 0 {
		limit = pagi.Limit
	}
	offset := 0
	if pagi.Page > 1 {
		offset = (pagi.Page - 1) * limit
	}

	var users []models.User
	err := query.
		Order(gormutil.OrderBy(r.db, user, sortBy, strings.ToLower(pagi.SortDir) != "asc")).
		Limit(limit).
		Offset(offset).
		Find(&users).Error
	if err != nil {
		return nil, 0, fmt.Errorf("gorm/user: list: %w", err)
	}
	return users, total, nil
}

// userByID is a struct condition on the primary key; pass "ID" to Where so an empty id matches nothing.
func userByUsername(username string) *models.User {
	return &models.User{UserDto: models.UserDto{Username: &username}}
}

func userByID(id string) *models.User {
	return &models.User{Base: models.Base{ID: id}}
}
