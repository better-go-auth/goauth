package orgsvc

// Shared authorization helpers for members, invitations and limits (fix plan phase 3):
//   - hasRole / isCreator: the one multi-role aware owner check (better-auth role.split(",").includes(creatorRole));
//   - checkRoleAssignment: the creator-role guard used by update-member-role and invite-member;
//   - validateRoles: every assigned role must exist (built-in, configured or dynamic), else ROLE_NOT_FOUND;
//   - hasOtherCreator: the "an organization keeps an owner" check;
//   - removeUserFromOrgTeams: team rows go with the membership;
//   - lockOrg / lockUser and the limit resolvers: limit counts run inside the insert's transaction and fail closed.

import (
	"context"
	"errors"
	"fmt"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	coremodels "github.com/better-go-auth/goauth/src/models"
	authdtos "github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
	orgrepo "github.com/better-go-auth/goauth/src/plugins/org/repository"
	"github.com/better-go-auth/goauth/src/providers/access"
)

// defaultOrgLimit is the default membership and invitation limit (better-auth: 100).
const defaultOrgLimit = 100

// hasRole reports whether the comma-separated role string roles holds role exactly
// (better-auth: member.role.split(",").includes(role)).
func hasRole(roles, role string) bool {
	if role == "" {
		return false
	}
	for _, r := range access.SplitRoles(roles) {
		if r == role {
			return true
		}
	}
	return false
}

// creatorRoleName is the role given to an organization's creator (Config.CreatorRole, default "owner").
func (s *OrgService) creatorRoleName() string {
	if s.Config.CreatorRole != "" {
		return s.Config.CreatorRole
	}
	return models.OrgRoleOwner.Str()
}

// isCreator reports whether roles holds the creator role. goauth's built-in "owner" is always treated as
// one too: with a custom CreatorRole it still has full access in legacy mode, so it must not be assignable or
// removable by non-owners either.
func (s *OrgService) isCreator(roles string) bool {
	return hasRole(roles, s.creatorRoleName()) || hasRole(roles, models.OrgRoleOwner.Str())
}

// validateRoles checks that every role in the comma-separated roles exists: owner/admin/member,
// the configured roles (AccessRoles / Config.Roles), the creator role, or a dynamic role of orgID.
func (s *OrgService) validateRoles(ctx context.Context, orgID, roles string) error {
	// Step 1: at least one role
	parts := access.SplitRoles(roles)
	if len(parts) == 0 {
		return orgerrors.ErrOrgRoleNotFound
	}
	for _, r := range parts {
		// Step 2: built-in, configured and creator roles
		if r == models.OrgRoleOwner.Str() || r == models.OrgRoleAdmin.Str() || r == models.OrgRoleMember.Str() ||
			r == s.creatorRoleName() || s.Config.IsPredefinedRole(r) {
			continue
		}
		// Step 3: dynamic roles of the organization
		if s.DynamicAccessControlEnabled() && s.orgRoleRepo != nil {
			if dr, err := s.orgRoleRepo.GetRole(ctx, orgID, r); err == nil && dr != nil {
				continue
			}
		}
		return orgerrors.ErrOrgRoleNotFound
	}
	return nil
}

// checkRoleAssignment is the creator-role guard (better-auth update-member-role / invite-member): only a
// member holding the creator role may assign it, or change a member who holds it. denied is the error for
// a non-creator (YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER or ..._INVITE_USER_WITH_THIS_ROLE). target is nil
// for invitations.
func (s *OrgService) checkRoleAssignment(requester, target *models.Member, newRoles string, denied error) error {
	// Step 1: who is involved
	requesterIsCreator := requester != nil && s.isCreator(string(requester.Role))
	settingCreator := s.isCreator(newRoles)
	targetIsCreator := target != nil && s.isCreator(string(target.Role))
	// Step 2: non-creators may neither hand out the creator role nor touch a creator
	if !requesterIsCreator && (settingCreator || targetIsCreator) {
		return denied
	}
	return nil
}

// hasOtherCreator reports whether orgID has a member other than excludeMemberID holding the creator role.
// Errors are returned (never treated as "yes"), so a failing query cannot orphan an organization.
func (s *OrgService) hasOtherCreator(ctx context.Context, orgID, excludeMemberID string) (bool, error) {
	const pageSize = 500
	for offset := 0; ; {
		// Step 1: one page of members
		page, total, err := s.memberRepo.ListMembersByOrgID(ctx, orgID, models.Pagination{Limit: pageSize, Offset: offset})
		if err != nil {
			return false, fmt.Errorf("orgsvc: list members: %w", err)
		}
		// Step 2: any other creator on it
		for _, m := range page {
			if m.ID != excludeMemberID && s.isCreator(string(m.Role)) {
				return true, nil
			}
		}
		// Step 3: next page
		offset += len(page)
		if len(page) == 0 || int64(offset) >= total {
			return false, nil
		}
	}
}

// removeUserFromOrgTeams deletes userID's team memberships in orgID's teams (better-auth removes them with
// the member). It is a no-op when teams are disabled.
func (s *OrgService) removeUserFromOrgTeams(ctx context.Context, orgID, userID string) error {
	if s.teamMemberRepo == nil || s.teamRepo == nil {
		return nil
	}
	// Step 1: the repository's single-statement cleanup when it has one
	if c, ok := s.teamMemberRepo.(orgrepo.IOrgTeamMembersCleaner); ok {
		return c.DeleteTeamMembersByOrgAndUser(ctx, orgID, userID)
	}
	// Step 2: otherwise walk the organization's teams
	const pageSize = 100
	for offset := 0; ; {
		teams, total, err := s.teamRepo.ListTeamsByOrgID(ctx, orgID, models.Pagination{Limit: pageSize, Offset: offset})
		if err != nil {
			return fmt.Errorf("orgsvc: list teams: %w", err)
		}
		for _, t := range teams {
			if tm, err := s.teamMemberRepo.GetTeamMember(ctx, t.ID, userID); err == nil && tm != nil {
				if err := s.teamMemberRepo.DeleteTeamMember(ctx, t.ID, userID); err != nil {
					return fmt.Errorf("orgsvc: delete team member: %w", err)
				}
			}
		}
		offset += len(teams)
		if len(teams) == 0 || int64(offset) >= total {
			return nil
		}
	}
}

// lockOrg locks orgID's row inside the transaction in ctx when the repository supports it, so a limit count
// and its insert are not interleaved with another request on the same organization.
func (s *OrgService) lockOrg(ctx context.Context, orgID string) error {
	if l, ok := s.orgRepo.(orgrepo.IOrgRowLocker); ok {
		if err := l.LockOrganization(ctx, orgID); err != nil {
			return fmt.Errorf("orgsvc: lock organization: %w", err)
		}
	}
	return nil
}

// lockUser locks userID's row inside the transaction in ctx when the repository supports it.
func (s *OrgService) lockUser(ctx context.Context, userID string) error {
	if l, ok := s.orgRepo.(orgrepo.IOrgRowLocker); ok {
		if err := l.LockUser(ctx, userID); err != nil {
			return fmt.Errorf("orgsvc: lock user: %w", err)
		}
	}
	return nil
}

// checkMembershipLimit fails with MEMBERSHIP_LIMIT_REACHED when orgID is full. A failing count is returned
// as an error (fail closed). Call it inside the transaction that inserts the member.
func (s *OrgService) checkMembershipLimit(ctx context.Context, user *coremodels.User, org *models.Organization) error {
	// Step 1: resolve the limit
	limit := defaultOrgLimit
	if s.Config.MembershipLimit != nil {
		limit = *s.Config.MembershipLimit
	}
	if s.Config.MembershipLimitFn != nil {
		fnLimit, err := s.Config.MembershipLimitFn(ctx, user, org)
		if err != nil {
			return err
		}
		limit = fnLimit
	}
	if limit <= 0 {
		return nil
	}
	// Step 2: count the members
	_, count, err := s.memberRepo.ListMembersByOrgID(ctx, org.ID, models.Pagination{Limit: 1})
	if err != nil {
		return fmt.Errorf("orgsvc: count members: %w", err)
	}
	if int(count) >= limit {
		return orgerrors.ErrMembershipLimitReached
	}
	return nil
}

// isDuplicateMember reports whether err is the repository's duplicate-membership error.
func isDuplicateMember(err error) bool {
	return errors.Is(err, orgrepo.ErrDuplicateMember)
}

// SessionRef returns the reference the HTTP layer passes to SetActiveOrganization, SetActiveTeam and
// LeaveOrganization: the session token when known, else the session id (claims-based authentication only
// carries the id). Both are accepted, in every session storage layout.
func SessionRef(sw *authdtos.SessionWithUser) string {
	if sw == nil {
		return ""
	}
	if sw.Session.Token != "" {
		return sw.Session.Token
	}
	return sw.Session.ID
}

// loadSession resolves ref (a session token or a session id) to the live session of userID. A session id
// is mapped to its token through the database row, or, for sessions kept only in secondary storage, through
// the user's live session list.
func (s *OrgService) loadSession(ctx context.Context, ref, userID string) *authdtos.SessionWithUser {
	if s.sessionMgr == nil || ref == "" {
		return nil
	}
	owned := func(sw *authdtos.SessionWithUser) bool {
		return sw != nil && (userID == "" || sw.User.ID == userID || sw.Session.UserID == userID)
	}
	// Step 1: a session id: look the token up in the database
	if sRepo, ok := s.userRepo.(repo_interfaces.ISessionRepo); ok {
		if dbSess, err := sRepo.FindSessionByID(ctx, ref); err == nil && dbSess != nil {
			if sw, err := s.sessionMgr.Get(ctx, dbSess.Token); err == nil && owned(sw) {
				return sw
			}
		}
	}
	// Step 2: a session token (every storage layout)
	if sw, err := s.sessionMgr.Get(ctx, ref); err == nil && owned(sw) {
		return sw
	}
	// Step 3: a session id without a database row (secondary storage only): find it among the user's
	// live sessions, which carry the token
	if userID != "" {
		if list, err := s.sessionMgr.List(ctx, userID); err == nil {
			for _, sd := range list {
				if sd.ID == ref && sd.Token != "" {
					if sw, err := s.sessionMgr.Get(ctx, sd.Token); err == nil && owned(sw) {
						return sw
					}
				}
			}
		}
	}
	return nil
}

// transaction runs fn in a transaction of the configured manager, or directly when the service was built
// without one (tests and custom wiring construct OrgService with a nil manager).
func (s *OrgService) transaction(ctx context.Context, fn func(ctx context.Context) error) error {
	if s.txManager == nil {
		return fn(ctx)
	}
	return s.txManager.Transaction(ctx, fn)
}
