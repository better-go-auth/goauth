package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	serv_interfaces "github.com/better-go-auth/goauth/src/app/services/interfaces"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/models/dtos"
	adminconfig "github.com/better-go-auth/goauth/src/plugins/admin/config"
	admindtos "github.com/better-go-auth/goauth/src/plugins/admin/dtos"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
)

// ListUserSessions returns all active sessions for a target user.
func (s *AdminService) ListUserSessions(ctx context.Context, input admindtos.AdminListUserSessionsInput, _ string) ([]dtos.SessionData, error) {
	if input.UserID == "" {
		return nil, autherr.New(autherr.BadRequest, "userId is required", http.StatusBadRequest)
	}

	sessions, err := s.adminRepo.ListUserSessions(ctx, input.UserID)
	if err != nil {
		return nil, err
	}
	return dtos.SessionsToData(sessions), nil
}

// RevokeUserSession invalidates a specific session for a user.
//
// It goes through the session manager (when wired), like every other revocation: the session leaves the DB,
// secondary storage and the active-sessions index, and the SessionRevoked hooks run (access-token blacklist).
func (s *AdminService) RevokeUserSession(ctx context.Context, input admindtos.AdminRevokeUserSessionInput, _ string) error {
	// Step 1: read the token / id (one is required)
	var token, id string
	if input.SessionToken != nil {
		token = *input.SessionToken
	}
	if input.ID != nil {
		id = *input.ID
	}
	if token == "" && id == "" {
		return autherr.New(autherr.BadRequest, "sessionToken or id is required", http.StatusBadRequest)
	}

	// Step 2: the session manager revokes by token, so resolve an id to its token first
	if s.sessionMgr != nil {
		if token == "" {
			sess, err := s.adminRepo.GetSessionByID(ctx, id)
			if err != nil {
				if autherr.IsNotFound(err) {
					// nothing to revoke (better-auth answers success for unknown sessions too)
					return nil
				}
				return fmt.Errorf("adminsvc: revoke session: %w", err)
			}
			if sess == nil {
				return nil
			}
			token = sess.Token
		}
		// Step 3: revoke through the manager (DB row, cache, active index, SessionRevoked hooks)
		if err := s.sessionMgr.Delete(ctx, token); err != nil {
			return fmt.Errorf("adminsvc: revoke session: %w", err)
		}
		return nil
	}

	// Step 4: no session manager (standalone use): delete the row and the cached copy directly
	if err := s.adminRepo.RevokeUserSession(ctx, id, token); err != nil {
		return fmt.Errorf("adminsvc: revoke session: %w", err)
	}
	if store := s.secondaryStorage; store != nil && token != "" {
		_ = store.Delete(ctx, token)
	}
	return nil
}

// RevokeUserSessions invalidates all active sessions for a target user.
func (s *AdminService) RevokeUserSessions(ctx context.Context, input admindtos.AdminRevokeUserSessionsInput, _ string) error {
	if input.UserID == "" {
		return autherr.New(autherr.BadRequest, "userId is required", http.StatusBadRequest)
	}

	// the session manager clears secondary storage itself and needs the active-sessions index to fire the
	// SessionRevoked hooks, so the raw cache cleanup runs only without it
	if s.sessionMgr != nil {
		if err := s.sessionMgr.DeleteUserSessions(ctx, input.UserID); err != nil {
			return fmt.Errorf("adminsvc: revoke user sessions: %w", err)
		}
	} else {
		deleteSecondaryStorageSessions(s.secondaryStorage, input.UserID)
		if err := s.adminRepo.RevokeUserSessions(ctx, input.UserID); err != nil {
			return fmt.Errorf("adminsvc: revoke user sessions: %w", err)
		}
	}
	return nil
}

//====================================   IMPERSINATION ===========================
//
//===============================================================================

// ImpersonateUser creates a new session acting as the target user.
func (s *AdminService) ImpersonateUser(ctx context.Context, input admindtos.AdminImpersonateUserInput, adminUser *dtos.UserResponse, reqMeta dtos.RequestMeta) (*dtos.SignInResponse, error) {
	if input.UserID == "" {
		return nil, autherr.New(autherr.BadRequest, "userId is required", http.StatusBadRequest)
	}

	targetUser, err := s.adminRepo.GetUserByID(ctx, input.UserID)
	if err != nil {
		return nil, autherr.ErrUserNotFound
	}
	// a banned target cannot get a session (better-auth BANNED_USER); an expired ban does not count
	if targetUser.Banned && (targetUser.BanExpires == nil || targetUser.BanExpires.After(time.Now())) {
		return nil, autherr.ErrBannedUser
	}

	// Impersonating an admin (admin role or adminUserIds) requires user:impersonate-admins,
	// unless AllowImpersonatingAdmins is set (better-auth YOU_CANNOT_IMPERSONATE_ADMINS).
	if s.adminConfig.IsAdminTarget(targetUser.ID, targetUser.Role.S()) && !s.adminConfig.AllowImpersonatingAdmins {
		callerID, callerRole := "", ""
		if adminUser != nil {
			callerID, callerRole = adminUser.ID, adminUser.Role
		}
		if !s.adminConfig.HasPermission(callerID, callerRole, adminconfig.PermUserImpersonateAdmins) {
			return nil, adminconfig.ErrCannotImpersonateAdmins
		}
	}

	expiresIn := s.adminConfig.ImpersonationSessionExpiresIn
	if expiresIn <= 0 {
		expiresIn = time.Hour
	}

	// 1. Better-Auth flow: create session via normal session service
	if s.sessionMgr != nil {
		sw, err := s.sessionMgr.Create(ctx, targetUser, serv_interfaces.SessionMeta{
			IPAddress: reqMeta.IPAddress,
			UserAgent: reqMeta.UserAgent,
		}, serv_interfaces.SessionCreateOptions{
			ImpersonatedBy: &adminUser.ID,
			ExpiresIn:      expiresIn,
		})
		if err != nil {
			return nil, fmt.Errorf("adminsvc: create impersonation session: %w", err)
		}
		userResp := dtos.UserFromModel(targetUser)
		return &dtos.SignInResponse{
			User:        &userResp,
			Token:       sw.Session.Token,
			SessionData: &sw.Session,
		}, nil
	}
	return nil, fmt.Errorf("adminsvc: session service not configured")
}

// StopImpersonating terminates the impersonation session identified by sessionID.
func (s *AdminService) StopImpersonating(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return autherr.New(autherr.BadRequest, "No active session provided", http.StatusBadRequest)
	}

	session, err := s.adminRepo.GetSessionByID(ctx, sessionID)
	if err != nil {
		return autherr.ErrSessionNotFound
	}

	if session.ImpersonatedBy == nil || *session.ImpersonatedBy == "" {
		return autherr.New(autherr.BadRequest, "Not currently impersonating a user", http.StatusBadRequest)
	}

	if s.sessionMgr != nil {
		if err := s.sessionMgr.Delete(ctx, session.Token); err != nil {
			return fmt.Errorf("adminsvc: delete impersonation session: %w", err)
		}
		return nil
	}
	if err := s.adminRepo.DeleteSessionByID(ctx, session.ID); err != nil {
		return fmt.Errorf("adminsvc: delete impersonation session: %w", err)
	}
	return nil
}

type activeSessionEntry struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
}

func deleteSecondaryStorageSessions(store sec_storage.SecondaryStorage, userID string) {
	if store == nil {
		return
	}
	key := "active-sessions-" + userID
	var list []activeSessionEntry

	if raw, _, err := store.Get(context.Background(), key); err == nil && raw != nil {
		if strVal, ok := raw.(string); ok {
			_ = json.Unmarshal([]byte(strVal), &list)
		}
	}

	for _, entry := range list {
		_ = store.Delete(context.Background(), entry.Token)
	}
	_ = store.Delete(context.Background(), key)
}
