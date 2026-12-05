package repo_interfaces

import (
	"context"
	"github.com/better-go-auth/goauth/src/common/dtos"
	"github.com/better-go-auth/goauth/src/models"
	"strings"
)

// IUserRepo defines the repository interface for User persistence.
type IUserRepo interface {
	// CreateUser inserts a new user and returns the created record.
	CreateUser(ctx context.Context, user *models.User) (*models.User, error)
	// FindUserByID fetches a non-deleted user by id.
	FindUserByID(ctx context.Context, id string) (*models.User, error)
	// FindUserByEmail fetches a user by email (case-insensitive).
	FindUserByEmail(ctx context.Context, email string) (*models.User, error)
	// FindUserByPhoneNumber returns the live user owning phoneNumber (phone-number plugin).
	FindUserByPhoneNumber(ctx context.Context, phoneNumber string) (*models.User, error)
	// FindUserByUsername returns the live user owning username, compared exactly (username plugin).
	FindUserByUsername(ctx context.Context, username string) (*models.User, error)
	// UpdateUser applies a partial update keyed by Go field name (e.g. "EmailVerified") and returns the updated record.
	UpdateUser(ctx context.Context, id string, data map[string]interface{}) (*models.User, error)
	// DeleteUser removes a user like better-auth (hard delete with cascade): the user's sessions and accounts
	// are deleted together with the user row. Plugin rows are removed by the UserDeleted hooks.
	DeleteUser(ctx context.Context, id string) error
	// SoftDeleteUser keeps the user row as a tombstone (deletedAt set, email anonymized, phone number and
	// username released) so the user disappears from every lookup but can still be audited.
	// Used instead of DeleteUser when config User.GoAuth.SoftDelete is on.
	SoftDeleteUser(ctx context.Context, id string) error
	// ListUsers returns a page of users matching the filter, plus the total count.
	ListUsers(ctx context.Context, filter UserFilter, pagi dtos.PaginationInput) ([]models.User, int64, error)
}

// IVerificationRepo defines the repository interface for verification codes and tokens.
type IVerificationRepo interface {
	// UpsertVerificationValue stores a verification, replacing any row with the same identifier.
	UpsertVerificationValue(ctx context.Context, verification *models.Verification) (*models.Verification, error)
	// FindVerificationValue fetches the newest verification for identifier.
	FindVerificationValue(ctx context.Context, identifier string) (*models.Verification, error)
	// DeleteVerificationByIdentifier deletes every verification with identifier.
	DeleteVerificationByIdentifier(ctx context.Context, identifier string) error
	// ConsumeVerificationValue deletes and returns the newest live verification for identifier.
	// Only one concurrent caller gets it; the others (and expired rows) get a not-found error.
	ConsumeVerificationValue(ctx context.Context, identifier string) (*models.Verification, error)
	// DeleteVerificationsByValue deletes the verifications holding value whose identifier starts with identifierPrefix
	// (e.g. every "reset-password:" token of one user). Empty arguments delete nothing.
	DeleteVerificationsByValue(ctx context.Context, identifierPrefix, value string) error
	// DeleteExpiredVerifications removes all expired verification records.
	DeleteExpiredVerifications(ctx context.Context) error
	// UpdateVerificationValue atomically replaces the value of verification id, but only while it still
	// holds oldValue (compare-and-swap). It reports false when another request changed or deleted the row
	// first, so attempt counters ("code:attempts") can't be lost by concurrent wrong guesses.
	UpdateVerificationValue(ctx context.Context, id, oldValue, newValue string) (bool, error)
	// CreateVerificationIfAbsent inserts verification only when no row has its ID yet (INSERT ... ON CONFLICT
	// DO NOTHING on the primary key) and reports whether it did. The identifier column is not unique in
	// better-auth's schema, so callers that need "create once per identifier" give the row a deterministic
	// ID (e.g. the identifier itself) and then compare-and-swap with UpdateVerificationValue.
	CreateVerificationIfAbsent(ctx context.Context, verification *models.Verification) (bool, error)
	// DeleteVerificationIfValue atomically deletes verification id, but only while it still holds value.
	// It reports false when another request changed or deleted the row first, so a code is used once.
	DeleteVerificationIfValue(ctx context.Context, id, value string) (bool, error)
}

// IOAuthAccountRepo defines the repository interface for OAuth Account persistence.
type IOAuthAccountRepo interface {
	// CreateAccount inserts a new account.
	CreateAccount(ctx context.Context, account *models.Account) (*models.Account, error)
	// FindAccountByProviderID fetches an account by (providerId, accountId).
	FindAccountByProviderID(ctx context.Context, providerID models.Providers, accountID string) (*models.Account, error)
	// FindAccountByUserAndProvider fetches a user's account for a specific provider.
	FindAccountByUserAndProvider(ctx context.Context, userID string, providerID models.Providers) (*models.Account, error)
	// UpdateAccount applies a partial update to an account.
	UpdateAccount(ctx context.Context, id string, data map[string]interface{}) (*models.Account, error)
	// DeleteAccounts removes all OAuth accounts for a user.
	DeleteAccounts(ctx context.Context, userID string) error
	// FindAccounts returns all accounts linked to a user.
	FindAccounts(ctx context.Context, userID string) ([]models.Account, error)
	// DeleteAccountByUserAndProvider removes a user's account for a specific provider
	// (used by Better Auth's /unlink-account).
	DeleteAccountByUserAndProvider(ctx context.Context, userID, providerID string) error
	// DeleteAccount removes one account by id.
	DeleteAccount(ctx context.Context, id string) error
}

// UserFilter allows filtering user list queries.
type UserFilter struct {
	Email       *string `json:"email"`
	Role        *string `json:"role"`
	Banned      *bool   `json:"banned"`
	SearchField *string `json:"searchField"`
	SearchValue *string `json:"searchValue"`
}

// UserListField maps an allowed sort/search name (API or column spelling) to its models.User Go field.
func UserListField(field string) (string, bool) {
	switch strings.ToLower(field) {
	case "id":
		return "ID", true
	case "name":
		return "Name", true
	case "email":
		return "Email", true
	case "role":
		return "Role", true
	case "banned":
		return "Banned", true
	case "createdat", "created_at":
		return "CreatedAt", true
	case "updatedat", "updated_at":
		return "UpdatedAt", true
	case "lastloginat", "last_login_at":
		return "LastLoginAt", true
	default:
		return "", false
	}
}

type IAuthRepos interface {
	IOAuthAccountRepo
	IUserRepo
	ISessionRepo
	IVerificationRepo
}

type AuthRepos struct {
	IUserRepo
	IOAuthAccountRepo
	ISessionRepo
	IVerificationRepo
}
