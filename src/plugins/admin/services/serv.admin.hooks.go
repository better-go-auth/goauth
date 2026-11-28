package services

import (
	"context"
	"fmt"
	"time"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins"
	"github.com/better-go-auth/goauth/src/plugins/admin/repository"
	"github.com/better-go-auth/goauth/src/providers/token"
)

// AdminHookService implements plugins.HookService for the admin plugin.
// It embeds plugins.DefaultHookService so any unhandled hook returns nil.
type AdminHookService struct {
	plugins.DefaultHookService
	adminRepo repository.IAdminRepo
}

// NewAdminHookService creates a new AdminHookService.
func NewAdminHookService(adminRepo repository.IAdminRepo) *AdminHookService {
	return &AdminHookService{
		adminRepo: adminRepo,
	}
}

// BeforeSessionCreate is better-auth's admin session.create.before hook: banned users get no session,
// and a ban whose BanExpires has passed is lifted instead.
//
// It fails closed: when the user cannot be loaded for any reason other than "not found" (DB error, timeout),
// no session is created, so a banned user never gets one because the ban check could not run.
func (h *AdminHookService) BeforeSessionCreate(ctx context.Context, session *models.Session, _ *token.CustomClaims) error {
	// Step 1: load the user; only a missing user (nothing to check) lets the session through
	user, err := h.adminRepo.GetUserByID(ctx, session.UserID)
	if err != nil {
		if autherr.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("admin: ban check: %w", err)
	}
	// Step 2: not banned
	if user == nil || !user.Banned {
		return nil
	}
	// Step 3: an expired ban is lifted; an active one rejects the session
	if user.BanExpires != nil && !user.BanExpires.After(time.Now()) {
		_, err := h.adminRepo.UnbanUser(ctx, user.ID)
		return err
	}
	return autherr.ErrBannedUser
}
