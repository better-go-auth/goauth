package orgsvc

import (
	"context"
	"strings"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	coremodels "github.com/better-go-auth/goauth/src/models"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/better-go-auth/goauth/src/plugins/org/dtos"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
)

// ─── Members ──────────────────────────────────────────────────────────────────

func (s *OrgService) GetMember(ctx context.Context, orgID, userID string) (*models.Member, error) {
	member, err := s.memberRepo.GetMemberByOrgAndUser(ctx, orgID, userID)
	if err != nil {
		return nil, orgerrors.ErrMemberNotFound
	}
	return member, nil
}

func (s *OrgService) GetMemberByID(ctx context.Context, memberID string) (*models.Member, error) {
	member, err := s.memberRepo.GetMemberByID(ctx, memberID)
	if err != nil || member == nil {
		return nil, orgerrors.ErrMemberNotFound
	}
	return member, nil
}

// ResolveMemberID resolves either a member ID or user email into a member ID for the given organization.
func (s *OrgService) ResolveMemberID(ctx context.Context, orgID, memberIDOrEmail string) (string, error) {
	// Step 1: Check if memberIDOrEmail matches a member ID directly in the target organization
	if m, err := s.memberRepo.GetMemberByID(ctx, memberIDOrEmail); err == nil && m != nil && m.OrganizationID == orgID {
		return m.ID, nil
	}
	// Step 2: Otherwise treat as email and look up user + membership
	if s.userRepo != nil {
		if u, err := s.userRepo.FindUserByEmail(ctx, strings.ToLower(strings.TrimSpace(memberIDOrEmail))); err == nil && u != nil {
			if m, err := s.memberRepo.GetMemberByOrgAndUser(ctx, orgID, u.ID); err == nil && m != nil {
				return m.ID, nil
			}
		}
	}
	return "", orgerrors.ErrMemberNotFound
}

func (s *OrgService) ListMembers(ctx context.Context, orgID string, pagi models.Pagination) ([]models.Member, int64, error) {
	return s.memberRepo.ListMembersByOrgID(ctx, orgID, pagi)
}

// UpdateMemberRole changes a member's role (better-auth POST /organization/update-member-role). All checks
// live here so direct Go callers are guarded like the HTTP route (A CRIT-01, N3): the requester must be a
// member of the target's organization holding member:update, every new role must exist, only a creator-role
// holder may assign the creator role or change a creator, and the last creator cannot be demoted.
func (s *OrgService) UpdateMemberRole(ctx context.Context, input dtos.UpdateMemberRoleInput, requestingUserID string) (*models.Member, error) {
	// Step 1: Fetch target member to be updated and make sure it belongs to the requested organization
	target, err := s.memberRepo.GetMemberByID(ctx, input.MemberID)
	if err != nil || target == nil {
		return nil, orgerrors.ErrMemberNotFound
	}
	if input.OrganizationID == "" {
		input.OrganizationID = target.OrganizationID
	}
	if target.OrganizationID != input.OrganizationID {
		return nil, orgerrors.ErrMemberNotFound
	}

	// Step 1b: The requester must be a member of the organization holding member:update
	requester, err := s.memberRepo.GetMemberByOrgAndUser(ctx, input.OrganizationID, requestingUserID)
	if err != nil || requester == nil {
		return nil, autherr.ErrForbidden
	}
	if !s.isOrgAdmin(ctx, input.OrganizationID, requestingUserID, "member", "update") {
		return nil, orgerrors.ErrNotAllowedToUpdateThisMember
	}

	// Step 1c: Validate the requested role (existence, creator-role guard, last creator)
	if err := s.checkMemberRoleChange(ctx, requester, target, string(input.Role)); err != nil {
		return nil, err
	}

	// Step 2: Fetch requesting user and organization for hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, target.OrganizationID)
	prevRole := string(target.Role)

	// Step 3: Execute beforeUpdateMemberRole lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeUpdateMemberRole != nil {
		hookData := orgconfig.BeforeUpdateMemberRoleData{
			Member:       target,
			NewRole:      string(input.Role),
			User:         reqUser,
			Organization: org,
		}
		override, err := s.Config.OrganizationHooks.BeforeUpdateMemberRole(ctx, hookData)
		if err != nil {
			return nil, err
		}
		if override != nil && *override != string(input.Role) {
			input.Role = models.OrgMemberRole(*override)
			// Step 3b: a hook-supplied role passes the same checks
			if err := s.checkMemberRoleChange(ctx, requester, target, string(input.Role)); err != nil {
				return nil, err
			}
		}
	}

	// Step 4: Update member role in repository
	updated, err := s.memberRepo.UpdateMember(ctx, input.MemberID, map[string]interface{}{"Role": string(input.Role)})
	if err != nil {
		return nil, err
	}

	// Step 5: Execute afterUpdateMemberRole lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterUpdateMemberRole != nil {
		_ = s.Config.OrganizationHooks.AfterUpdateMemberRole(ctx, orgconfig.AfterUpdateMemberRoleData{
			Member:       updated,
			PreviousRole: prevRole,
			User:         reqUser,
			Organization: org,
		})
	}

	return updated, nil
}

// checkMemberRoleChange validates giving target the comma-separated newRole on behalf of requester.
func (s *OrgService) checkMemberRoleChange(ctx context.Context, requester, target *models.Member, newRole string) error {
	// Step 1: every role must exist (ROLE_NOT_FOUND)
	if err := s.validateRoles(ctx, target.OrganizationID, newRole); err != nil {
		return err
	}
	// Step 2: only creators may assign the creator role or change a creator
	if err := s.checkRoleAssignment(requester, target, newRole, orgerrors.ErrNotAllowedToUpdateThisMember); err != nil {
		return err
	}
	// Step 3: demoting a creator must leave another one (better-auth: you cannot leave the organization without an owner)
	if s.isCreator(string(target.Role)) && !s.isCreator(newRole) {
		other, err := s.hasOtherCreator(ctx, target.OrganizationID, target.ID)
		if err != nil {
			return err
		}
		if !other {
			return orgerrors.ErrCannotLeaveWithoutOwner
		}
	}
	return nil
}

func (s *OrgService) RemoveMember(ctx context.Context, input dtos.RemoveMemberInput, requestingUserID string) error {
	// Step 1: Permission check - requester must be an organization admin/owner
	if !s.isOrgAdmin(ctx, input.OrganizationID, requestingUserID, "member", "delete") {
		return autherr.ErrForbidden
	}

	// Step 2: Fetch target member and validate it belongs to the organization
	target, err := s.memberRepo.GetMemberByID(ctx, input.MemberID)
	if err != nil || target == nil || target.OrganizationID != input.OrganizationID {
		return orgerrors.ErrMemberNotFound
	}

	// Step 3: Organization owner cannot be removed (multi-role "owner,admin" and a custom CreatorRole included)
	if s.isCreator(string(target.Role)) {
		return orgerrors.ErrCannotRemoveOwner
	}

	// Step 4: Fetch requesting user and organization for hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, input.OrganizationID)

	// Step 5: Execute beforeRemoveMember lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeRemoveMember != nil {
		if err := s.Config.OrganizationHooks.BeforeRemoveMember(ctx, orgconfig.BeforeRemoveMemberData{
			Member:       target,
			User:         reqUser,
			Organization: org,
		}); err != nil {
			return err
		}
	}

	// Step 6: Delete member and the user's team memberships in this organization (one transaction)
	if err := s.deleteMembership(ctx, target); err != nil {
		return err
	}

	// Step 7: Execute afterRemoveMember lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterRemoveMember != nil {
		_ = s.Config.OrganizationHooks.AfterRemoveMember(ctx, orgconfig.AfterRemoveMemberData{
			Member:       target,
			User:         reqUser,
			Organization: org,
		})
	}

	return nil
}

// deleteMembership removes member and its user's team rows in the member's organization in one transaction.
func (s *OrgService) deleteMembership(ctx context.Context, member *models.Member) error {
	return s.transaction(ctx, func(txCtx context.Context) error {
		// Step 1: team memberships of the organization's teams
		if err := s.removeUserFromOrgTeams(txCtx, member.OrganizationID, member.UserID); err != nil {
			return err
		}
		// Step 2: the membership itself
		return s.memberRepo.DeleteMemberByID(txCtx, member.ID)
	})
}

// LeaveOrganization allows an authenticated member to voluntarily leave an organization.
// Sole owners are blocked with ErrCannotLeaveAsSoleOwner; active session org context is cleared if it matched.
// sessionID is the caller's session token (preferred; required for sessions kept only in secondary storage)
// or session id.
func (s *OrgService) LeaveOrganization(ctx context.Context, orgID, userID, sessionID string) error {
	// Step 1: Verify caller is currently a member of the organization
	member, err := s.memberRepo.GetMemberByOrgAndUser(ctx, orgID, userID)
	if err != nil || member == nil {
		return orgerrors.ErrMemberNotFound
	}

	// Step 2: If leaving member is an owner (multi-role and CreatorRole aware), ensure another owner remains
	if s.isCreator(string(member.Role)) {
		hasOtherOwner, err := s.hasOtherCreator(ctx, orgID, member.ID)
		if err != nil {
			return err
		}
		if !hasOtherOwner {
			return orgerrors.ErrCannotLeaveAsSoleOwner
		}
	}

	// Step 3: Fetch user and organization for hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && userID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, userID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, orgID)

	// Step 4: Execute beforeRemoveMember lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeRemoveMember != nil {
		if err := s.Config.OrganizationHooks.BeforeRemoveMember(ctx, orgconfig.BeforeRemoveMemberData{
			Member:       member,
			User:         reqUser,
			Organization: org,
		}); err != nil {
			return err
		}
	}

	// Step 5: Delete caller's membership record and team memberships in this organization
	if err := s.deleteMembership(ctx, member); err != nil {
		return err
	}

	// Step 6: Clear ActiveOrganizationID on session if it currently points to the left organization
	if sessionID != "" {
		shouldClear := false
		if sw := s.loadSession(ctx, sessionID, userID); sw != nil {
			if sw.Session.ActiveOrganizationID != nil && *sw.Session.ActiveOrganizationID == orgID {
				shouldClear = true
			}
		} else if sRepo, ok := s.userRepo.(repo_interfaces.ISessionRepo); ok {
			// no session manager: read the database row
			if dbSess, err := sRepo.FindSessionByID(ctx, sessionID); err == nil && dbSess != nil {
				if dbSess.ActiveOrganizationID != nil && *dbSess.ActiveOrganizationID == orgID {
					shouldClear = true
				}
			}
		}
		if shouldClear {
			_, _ = s.SetActiveOrganization(ctx, sessionID, nil, userID, "")
		}
	}

	// Step 7: Execute afterRemoveMember lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterRemoveMember != nil {
		_ = s.Config.OrganizationHooks.AfterRemoveMember(ctx, orgconfig.AfterRemoveMemberData{
			Member:       member,
			User:         reqUser,
			Organization: org,
		})
	}

	return nil
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func isAdminOrOwner(m *models.Member) bool {
	return m != nil && (hasRole(string(m.Role), models.OrgRoleOwner.Str()) || hasRole(string(m.Role), models.OrgRoleAdmin.Str()))
}
