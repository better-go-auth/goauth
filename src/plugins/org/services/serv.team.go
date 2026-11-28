// Package orgsvc implements team and dynamic access control services.
package orgsvc

import (
	"context"
	"fmt"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/config"
	coremodels "github.com/better-go-auth/goauth/src/models"
	authdtos "github.com/better-go-auth/goauth/src/models/dtos"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/better-go-auth/goauth/src/plugins/org/dtos"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
)

// ─── Teams Operations ─────────────────────────────────────────────────────────

func (s *OrgService) CreateTeam(ctx context.Context, input dtos.CreateTeamInput, requestingUserID string) (*models.Team, error) {
	// Step 1: Verify teams are enabled in organization configuration
	if !s.TeamsEnabled() {
		return nil, orgerrors.ErrTeamsDisabled
	}

	// Step 2: Verify requesting user is an organization admin/owner
	if !s.isOrgAdmin(ctx, input.OrganizationID, requestingUserID, "team", "create") {
		return nil, autherr.ErrForbidden
	}

	// Step 3: Fetch requesting user and organization for limit and hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, input.OrganizationID)

	// Step 4: Resolve maximum teams limit (counted inside the insert's transaction, Step 6)
	maxTeams := 0
	if s.Config.Teams.MaximumTeams != nil {
		maxTeams = *s.Config.Teams.MaximumTeams
	}
	if s.Config.Teams.MaximumTeamsFn != nil {
		max, err := s.Config.Teams.MaximumTeamsFn(ctx, orgconfig.TeamLimitData{
			OrganizationID: input.OrganizationID,
			User:           reqUser,
		})
		if err != nil {
			return nil, err
		}
		// both limits apply: keep the stricter one
		if max > 0 && (s.Config.Teams.MaximumTeams == nil || max < maxTeams) {
			maxTeams = max
		}
	}
	checkTeams := s.Config.Teams.MaximumTeams != nil || maxTeams > 0

	// Step 5: Execute beforeCreateTeam lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeCreateTeam != nil {
		hookData := orgconfig.BeforeCreateTeamData{
			Team:         input,
			User:         reqUser,
			Organization: org,
		}
		override, err := s.Config.OrganizationHooks.BeforeCreateTeam(ctx, hookData)
		if err != nil {
			return nil, err
		}
		if override != nil {
			input = *override
		}
	}

	// Step 6: Construct and persist new team; the limit count and the insert share a transaction with the
	// organization locked, and a failing count is an error (fail closed)
	now := coremodels.TimeNow()
	team := &models.Team{
		Base:           coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
		Name:           input.Name,
		OrganizationID: input.OrganizationID,
	}
	var created *models.Team
	err := s.transaction(ctx, func(txCtx context.Context) error {
		if checkTeams {
			if err := s.lockOrg(txCtx, input.OrganizationID); err != nil {
				return err
			}
			_, total, err := s.teamRepo.ListTeamsByOrgID(txCtx, input.OrganizationID, models.Pagination{Limit: 1})
			if err != nil {
				return fmt.Errorf("orgsvc: count teams: %w", err)
			}
			if int(total) >= maxTeams {
				return orgerrors.ErrMaximumTeamsReached
			}
		}
		var err error
		created, err = s.teamRepo.CreateTeam(txCtx, team)
		return err
	})
	if err != nil {
		return nil, err
	}

	// Step 7: Execute afterCreateTeam lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterCreateTeam != nil {
		_ = s.Config.OrganizationHooks.AfterCreateTeam(ctx, orgconfig.AfterCreateTeamData{
			Team:         created,
			User:         reqUser,
			Organization: org,
		})
	}

	return created, nil
}

func (s *OrgService) GetTeam(ctx context.Context, teamID string, requestingUserID string) (*models.Team, error) {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return nil, orgerrors.ErrTeamsDisabled
	}
	// Step 2: Load target team
	team, err := s.teamRepo.GetTeamByID(ctx, teamID)
	if err != nil || team == nil {
		return nil, orgerrors.ErrTeamNotFound
	}
	// Step 3: Verify requesting user is a member of the organization
	m, err := s.memberRepo.GetMemberByOrgAndUser(ctx, team.OrganizationID, requestingUserID)
	if err != nil || m == nil {
		return nil, autherr.ErrForbidden
	}
	return team, nil
}

func (s *OrgService) UpdateTeam(ctx context.Context, input dtos.UpdateTeamInput, requestingUserID string) (*models.Team, error) {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return nil, orgerrors.ErrTeamsDisabled
	}

	// Step 2: Fetch existing team
	team, err := s.teamRepo.GetTeamByID(ctx, input.TeamID)
	if err != nil || team == nil {
		return nil, orgerrors.ErrTeamNotFound
	}

	// Step 3: Verify requesting user is an organization admin/owner
	if !s.isOrgAdmin(ctx, team.OrganizationID, requestingUserID, "team", "update") {
		return nil, autherr.ErrForbidden
	}

	// Step 4: Fetch user and organization for hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, team.OrganizationID)

	// Step 5: Execute beforeUpdateTeam lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeUpdateTeam != nil {
		hookData := orgconfig.BeforeUpdateTeamData{
			Team:         team,
			Updates:      input,
			User:         reqUser,
			Organization: org,
		}
		override, err := s.Config.OrganizationHooks.BeforeUpdateTeam(ctx, hookData)
		if err != nil {
			return nil, err
		}
		if override != nil {
			input = *override
		}
	}

	// Step 6: Update team in repository
	updated, err := s.teamRepo.UpdateTeam(ctx, input.TeamID, map[string]interface{}{"Name": input.Name})
	if err != nil {
		return nil, err
	}

	// Step 7: Execute afterUpdateTeam lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterUpdateTeam != nil {
		_ = s.Config.OrganizationHooks.AfterUpdateTeam(ctx, orgconfig.AfterUpdateTeamData{
			Team:         updated,
			User:         reqUser,
			Organization: org,
		})
	}

	return updated, nil
}

func (s *OrgService) DeleteTeam(ctx context.Context, input dtos.DeleteTeamInput, requestingUserID string) error {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return orgerrors.ErrTeamsDisabled
	}

	// Step 2: Fetch existing team
	team, err := s.teamRepo.GetTeamByID(ctx, input.TeamID)
	if err != nil || team == nil {
		return orgerrors.ErrTeamNotFound
	}

	// Step 3: Verify requesting user is an organization admin/owner
	if !s.isOrgAdmin(ctx, team.OrganizationID, requestingUserID, "team", "delete") {
		return autherr.ErrForbidden
	}

	// Step 4: Check if removing all teams is prohibited (a failing count is an error, never "allowed")
	if !s.Config.Teams.AllowRemovingAllTeams {
		_, total, err := s.teamRepo.ListTeamsByOrgID(ctx, team.OrganizationID, models.Pagination{Limit: 1})
		if err != nil {
			return fmt.Errorf("orgsvc: count teams: %w", err)
		}
		if total <= 1 {
			return orgerrors.ErrCannotRemoveAllTeams
		}
	}

	// Step 5: Fetch user and organization for hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, team.OrganizationID)

	// Step 6: Execute beforeDeleteTeam lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeDeleteTeam != nil {
		if err := s.Config.OrganizationHooks.BeforeDeleteTeam(ctx, orgconfig.BeforeDeleteTeamData{
			Team:         team,
			User:         reqUser,
			Organization: org,
		}); err != nil {
			return err
		}
	}

	// Step 7: Delete team from repository
	if err := s.teamRepo.DeleteTeam(ctx, input.TeamID); err != nil {
		return err
	}

	// Step 8: Execute afterDeleteTeam lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterDeleteTeam != nil {
		_ = s.Config.OrganizationHooks.AfterDeleteTeam(ctx, orgconfig.AfterDeleteTeamData{
			Team:         team,
			User:         reqUser,
			Organization: org,
		})
	}

	return nil
}

func (s *OrgService) ListTeams(ctx context.Context, orgID string, requestingUserID string, pagi models.Pagination) ([]models.Team, int64, error) {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return nil, 0, orgerrors.ErrTeamsDisabled
	}
	// Step 2: Verify requesting user is a member of the organization
	requester, err := s.memberRepo.GetMemberByOrgAndUser(ctx, orgID, requestingUserID)
	if err != nil || requester == nil {
		return nil, 0, autherr.ErrForbidden
	}
	return s.teamRepo.ListTeamsByOrgID(ctx, orgID, pagi)
}

func (s *OrgService) AddTeamMember(ctx context.Context, input dtos.AddTeamMemberInput, requestingUserID string) (*models.TeamMember, error) {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return nil, orgerrors.ErrTeamsDisabled
	}

	// Step 2: Fetch existing team
	team, err := s.teamRepo.GetTeamByID(ctx, input.TeamID)
	if err != nil || team == nil {
		return nil, orgerrors.ErrTeamNotFound
	}

	// Step 3: Verify requesting user is an organization admin/owner
	if !s.isOrgAdmin(ctx, team.OrganizationID, requestingUserID, "member", "update") {
		return nil, autherr.ErrForbidden
	}

	// Step 4: Ensure target user is a member of the organization
	targetMember, err := s.memberRepo.GetMemberByOrgAndUser(ctx, team.OrganizationID, input.UserID)
	if err != nil || targetMember == nil {
		return nil, orgerrors.ErrMemberNotFound
	}

	// Step 5: Check if user is already a team member
	existing, err := s.teamMemberRepo.GetTeamMember(ctx, input.TeamID, input.UserID)
	if err == nil && existing != nil {
		return nil, orgerrors.ErrAlreadyTeamMember
	}

	// Step 6: Fetch user and organization for limit and hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, team.OrganizationID)

	// Step 7: Resolve maximum members per team limit (counted inside the insert's transaction, Step 9)
	maxMembers := 0
	if s.Config.Teams.MaximumMembersPerTeam != nil {
		maxMembers = *s.Config.Teams.MaximumMembersPerTeam
	}
	if s.Config.Teams.MaximumMembersPerTeamFn != nil {
		max, err := s.Config.Teams.MaximumMembersPerTeamFn(ctx, orgconfig.TeamMemberLimitData{
			TeamID:         input.TeamID,
			OrganizationID: team.OrganizationID,
			User:           reqUser,
		})
		if err != nil {
			return nil, err
		}
		// both limits apply: keep the stricter one
		if max > 0 && (s.Config.Teams.MaximumMembersPerTeam == nil || max < maxMembers) {
			maxMembers = max
		}
	}
	checkMembers := s.Config.Teams.MaximumMembersPerTeam != nil || maxMembers > 0

	// Step 8: Execute beforeAddTeamMember lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeAddTeamMember != nil {
		hookData := orgconfig.BeforeAddTeamMemberData{
			TeamMember:   input,
			Team:         team,
			User:         reqUser,
			Organization: org,
		}
		override, err := s.Config.OrganizationHooks.BeforeAddTeamMember(ctx, hookData)
		if err != nil {
			return nil, err
		}
		if override != nil {
			input = *override
		}
	}

	// Step 9: Construct and persist new team member; the limit count and the insert share a transaction
	// with the organization locked, and a failing count is an error (fail closed)
	now := coremodels.TimeNow()
	tm := &models.TeamMember{
		Base:   coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
		TeamID: input.TeamID,
		UserID: input.UserID,
	}
	var created *models.TeamMember
	err = s.transaction(ctx, func(txCtx context.Context) error {
		if checkMembers {
			if err := s.lockOrg(txCtx, team.OrganizationID); err != nil {
				return err
			}
			_, count, err := s.teamMemberRepo.ListMembersByTeamID(txCtx, input.TeamID, models.Pagination{Limit: 1})
			if err != nil {
				return fmt.Errorf("orgsvc: count team members: %w", err)
			}
			if int(count) >= maxMembers {
				return orgerrors.ErrMaximumTeamMembersReached
			}
		}
		var err error
		created, err = s.teamMemberRepo.CreateTeamMember(txCtx, tm)
		return err
	})
	if err != nil {
		return nil, err
	}

	// Step 10: Execute afterAddTeamMember lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterAddTeamMember != nil {
		_ = s.Config.OrganizationHooks.AfterAddTeamMember(ctx, orgconfig.AfterAddTeamMemberData{
			TeamMember:   created,
			Team:         team,
			User:         reqUser,
			Organization: org,
		})
	}

	return created, nil
}

func (s *OrgService) RemoveTeamMember(ctx context.Context, input dtos.RemoveTeamMemberInput, requestingUserID string) error {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return orgerrors.ErrTeamsDisabled
	}

	// Step 2: Fetch existing team
	team, err := s.teamRepo.GetTeamByID(ctx, input.TeamID)
	if err != nil || team == nil {
		return orgerrors.ErrTeamNotFound
	}

	// Step 3: Permission check - user can remove themselves or an org admin/owner can remove
	if requestingUserID != input.UserID {
		if !s.isOrgAdmin(ctx, team.OrganizationID, requestingUserID, "member", "delete") {
			return autherr.ErrForbidden
		}
	}

	// Step 4: Verify existing team member record
	existing, err := s.teamMemberRepo.GetTeamMember(ctx, input.TeamID, input.UserID)
	if err != nil || existing == nil {
		return orgerrors.ErrTeamMemberNotFound
	}

	// Step 5: Fetch user and organization for hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, team.OrganizationID)

	// Step 6: Execute beforeRemoveTeamMember lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeRemoveTeamMember != nil {
		if err := s.Config.OrganizationHooks.BeforeRemoveTeamMember(ctx, orgconfig.BeforeRemoveTeamMemberData{
			TeamMember:   existing,
			Team:         team,
			User:         reqUser,
			Organization: org,
		}); err != nil {
			return err
		}
	}

	// Step 7: Delete team member from repository
	if err := s.teamMemberRepo.DeleteTeamMember(ctx, input.TeamID, input.UserID); err != nil {
		return err
	}

	// Step 8: Execute afterRemoveTeamMember lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterRemoveTeamMember != nil {
		_ = s.Config.OrganizationHooks.AfterRemoveTeamMember(ctx, orgconfig.AfterRemoveTeamMemberData{
			TeamMember:   existing,
			Team:         team,
			User:         reqUser,
			Organization: org,
		})
	}

	return nil
}

func (s *OrgService) ListTeamMembers(ctx context.Context, teamID string, requestingUserID string, pagi models.Pagination) ([]models.TeamMember, int64, error) {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return nil, 0, orgerrors.ErrTeamsDisabled
	}
	// Step 2: Load target team
	team, err := s.teamRepo.GetTeamByID(ctx, teamID)
	if err != nil || team == nil {
		return nil, 0, orgerrors.ErrTeamNotFound
	}
	// Step 3: Verify requesting user is a member of the organization
	m, err := s.memberRepo.GetMemberByOrgAndUser(ctx, team.OrganizationID, requestingUserID)
	if err != nil || m == nil {
		return nil, 0, autherr.ErrForbidden
	}
	return s.teamMemberRepo.ListMembersByTeamID(ctx, teamID, pagi)
}

// SetActiveTeam sets (or clears) the session's active team. sessionID is the session token (required for
// sessions kept only in secondary storage) or the session id. The caller must be a member of the team's
// organization and of the team.
func (s *OrgService) SetActiveTeam(ctx context.Context, sessionID string, teamID *string, userID string) (*authdtos.SessionWithUser, error) {
	// Step 1: Verify teams are enabled
	if !s.TeamsEnabled() {
		return nil, orgerrors.ErrTeamsDisabled
	}
	// Step 2: A team must exist, the caller must belong to its organization and to the team
	if teamID != nil && *teamID != "" {
		team, err := s.teamRepo.GetTeamByID(ctx, *teamID)
		if err != nil || team == nil {
			return nil, orgerrors.ErrTeamNotFound
		}
		if m, err := s.memberRepo.GetMemberByOrgAndUser(ctx, team.OrganizationID, userID); err != nil || m == nil {
			return nil, autherr.ErrForbidden
		}
		tm, err := s.teamMemberRepo.GetTeamMember(ctx, *teamID, userID)
		if err != nil || tm == nil {
			return nil, autherr.ErrForbidden
		}
	}
	if s.sessionMgr == nil {
		return nil, autherr.New("INTERNAL_ERROR", "session manager not available", 500)
	}

	// Step 3: Update the caller's own session
	patch := config.SessionPatch{ActiveTeamID: teamID}
	var updatedSession *authdtos.SessionWithUser
	if sw := s.loadSession(ctx, sessionID, userID); sw != nil {
		updatedSession, _ = s.sessionMgr.UpdatePatch(ctx, sw, patch)
	}
	if updatedSession == nil {
		return nil, autherr.ErrInvalidToken
	}
	return updatedSession, nil
}
