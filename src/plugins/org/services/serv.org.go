// Package orgsvc implements IOrgService for multi-tenancy.
package orgsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/better-go-auth/goauth/src/providers/access"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	corerepo "github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	serv_interfaces "github.com/better-go-auth/goauth/src/app/services/interfaces"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/interfaces"
	"github.com/better-go-auth/goauth/src/config"
	coremodels "github.com/better-go-auth/goauth/src/models"
	authdtos "github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/plugins"

	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/better-go-auth/goauth/src/plugins/org/dtos"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
	orgrepo "github.com/better-go-auth/goauth/src/plugins/org/repository"
	"github.com/better-go-auth/goauth/src/providers/bgtask"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
)

// l1RoleCacheItem holds in-memory cached organization roles with expiration.
type l1RoleCacheItem struct {
	roles     map[string]*models.OrganizationRole
	expiresAt time.Time
}

// OrgService implements IOrgService.
type OrgService struct {
	orgRepo        orgrepo.IOrgRepo
	memberRepo     orgrepo.IMemberRepo
	inviteRepo     orgrepo.IInvitationRepo
	teamRepo       orgrepo.ITeamRepo
	teamMemberRepo orgrepo.ITeamMemberRepo
	orgRoleRepo    orgrepo.IOrganizationRoleRepo
	// sessionRepo repoimpl2.ISessionRepo
	// emailSender emailiface.IVerificationSender
	userRepo   corerepo.IUserRepo
	sessionMgr serv_interfaces.ISessionManager

	// baseURL     string
	// basePath    string
	txManager interfaces.ITransactionManager
	hooks     plugins.HookRegistry

	Cfg    config.AuthConfig
	Config orgconfig.OrgConfig

	// SecondaryStorage and L1 in-memory cache for dynamic role definitions (Phase 6)
	secStorage sec_storage.SecondaryStorage
	l1Roles    sync.Map // key: orgID (string), val: *l1RoleCacheItem

	// mail runs invitation sends in the background (GoAuth.SendEmailAsync, default on); built on first use
	// because Cfg is set after New
	mailOnce sync.Once
	mail     *bgtask.Runner
}

// deliver runs an invitation send inline (GoAuth.SendEmailAsync = config.SyncEmail()) or from the bounded
// background runner with a context detached from the request. Failures are logged either way: the
// invitation row is already created, so a failed send never fails InviteMember (resend covers it).
func (s *OrgService) deliver(ctx context.Context, name string, send func(ctx context.Context) error) {
	// Step 1: synchronous mode runs the sender in the request
	if !s.Cfg.GoAuth.EmailSendAsync() {
		if err := send(ctx); err != nil {
			slog.Error("goauth: org invitation send failed", "task", name, "error", err)
		}
		return
	}
	// Step 2: background mode (the runner detaches ctx from the request and logs errors)
	s.mailOnce.Do(func() { s.mail = bgtask.New(0, s.Cfg.GoAuth.SendEmailTimeout) })
	s.mail.Go(ctx, name, send)
}

// WaitForEmails blocks until every background invitation send started so far has finished (tests, shutdown).
func (s *OrgService) WaitForEmails() {
	s.mailOnce.Do(func() { s.mail = bgtask.New(0, s.Cfg.GoAuth.SendEmailTimeout) })
	s.mail.Wait()
}

var _ IOrgService = (*OrgService)(nil)

// SetHooks configures lifecycle hooks on the org service.
func (s *OrgService) SetHooks(hooks plugins.HookRegistry) {
	s.hooks = hooks
}

// SetSessionService configures the normal session service on the org service.
func (s *OrgService) SetSessionService(sessionServ serv_interfaces.ISessionManager) {
	s.sessionMgr = sessionServ
}

// SetRepositories configures team and role repos on the org service
// conditionally based on whether teams or dynamic access control are enabled.
func (s *OrgService) SetRepositories(repos orgrepo.OrgRepositories) {
	// Step 1: If teams are enabled in config, set the team and team member repositories
	if s.TeamsEnabled() {
		s.teamRepo = repos.ITeamRepo
		s.teamMemberRepo = repos.ITeamMemberRepo
	}
	// Step 2: If dynamic access control is enabled in config, set the organization role repository
	if s.DynamicAccessControlEnabled() {
		s.orgRoleRepo = repos.IOrganizationRoleRepo
	}
}

// SetSecondaryStorage configures secondary storage for dynamic role caching.
func (s *OrgService) SetSecondaryStorage(storage sec_storage.SecondaryStorage) {
	s.secStorage = storage
}

// HandleUserDeleted cleans up a deleted user's memberships across organizations.
func (s *OrgService) HandleUserDeleted(ctx context.Context, userID string) error {
	orgs, err := s.orgRepo.ListOrgsByUserID(ctx, userID)
	if err == nil {
		for _, o := range orgs {
			_ = s.memberRepo.DeleteMemberByOrgAndUser(ctx, o.ID, userID)
		}
	}
	return nil
}

// New creates a new OrgService.
func New(
	orgRepo orgrepo.IOrgRepo,
	memberRepo orgrepo.IMemberRepo,
	inviteRepo orgrepo.IInvitationRepo,
	txManager interfaces.ITransactionManager,
	authRepos repo_interfaces.IAuthRepos,
	sessionMgr serv_interfaces.ISessionManager,
) *OrgService {
	return &OrgService{
		orgRepo:    orgRepo,
		memberRepo: memberRepo,
		inviteRepo: inviteRepo,
		userRepo:   authRepos,
		sessionMgr: sessionMgr,
		txManager:  txManager,
	}
}

// ─── Org CRUD ─────────────────────────────────────────────────────────────────

func (s *OrgService) CreateOrganization(ctx context.Context, creatorUserID string, input dtos.CreateOrgInput) (*models.Organization, error) {
	// Step 1: Fetch creator user details from repository if available
	var creatorUser *coremodels.User
	if s.userRepo != nil && creatorUserID != "" {
		creatorUser, _ = s.userRepo.FindUserByID(ctx, creatorUserID)
	}

	// Step 2: Check whether user is allowed to create organizations
	if s.Config.AllowUserToCreateOrganization != nil && !*s.Config.AllowUserToCreateOrganization {
		return nil, orgerrors.ErrUserCannotCreateOrg
	}
	if s.Config.AllowUserToCreateOrganizationFn != nil {
		allowed, err := s.Config.AllowUserToCreateOrganizationFn(ctx, creatorUser)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, orgerrors.ErrUserCannotCreateOrg
		}
	}

	// Step 3: Check organization creation limits for user (the OrganizationLimit count runs again inside
	// the transaction below; OrganizationLimitFn is the application's own decision)
	if s.Config.OrganizationLimitFn != nil {
		reached, err := s.Config.OrganizationLimitFn(ctx, creatorUser)
		if err != nil {
			return nil, err
		}
		if reached {
			return nil, orgerrors.ErrOrganizationLimitReached
		}
	}

	// Step 4: Execute beforeCreateOrganization lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeCreateOrganization != nil {
		hookData := orgconfig.BeforeCreateOrgData{
			Organization: input,
			User:         creatorUser,
		}
		override, err := s.Config.OrganizationHooks.BeforeCreateOrganization(ctx, hookData)
		if err != nil {
			return nil, err
		}
		if override != nil {
			input = *override
		}
	}

	// Step 5: Check slug uniqueness
	slug := strings.ToLower(strings.TrimSpace(input.Slug))
	if existing, err := s.orgRepo.GetOrgBySlug(ctx, slug); err == nil && existing != nil {
		return nil, orgerrors.ErrSlugTaken
	}

	// Step 6: Determine initial organization approval status uniformly for all callers
	orgStatus := models.OrgStatusActive
	if s.Config.OrgNeedsApproval {
		orgStatus = models.OrgStatusPending
	}

	// Step 7: Resolve creator role (default "owner")
	creatorRole := models.OrgRoleOwner
	if s.Config.CreatorRole != "" {
		creatorRole = models.OrgMemberRole(s.Config.CreatorRole)
	}

	// Step 8: Construct and persist organization and owner member in database within transaction
	now := coremodels.TimeNow()
	org := &models.Organization{
		Base:      coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
		Name:      input.Name,
		Slug:      slug,
		Logo:      input.Logo,
		Metadata:  input.Metadata,
		CreatedBy: creatorUserID,
		Status:    orgStatus,
		OrgType:   input.OrgType,
	}

	var created *models.Organization
	var creatorMember *models.Member
	var createdDefaultTeam *models.Team
	err := s.transaction(ctx, func(txCtx context.Context) error {
		// Step 8a: OrganizationLimit: count with the creator's row locked, so concurrent creates cannot
		// all pass; a failing count is an error (fail closed)
		if s.Config.OrganizationLimit != nil {
			if err := s.lockUser(txCtx, creatorUserID); err != nil {
				return err
			}
			orgs, err := s.orgRepo.ListOrgsByUserID(txCtx, creatorUserID)
			if err != nil {
				return fmt.Errorf("orgsvc: count organizations: %w", err)
			}
			if len(orgs) >= *s.Config.OrganizationLimit {
				return orgerrors.ErrOrganizationLimitReached
			}
		}

		// Step 8b: Persist the organization
		var err error
		created, err = s.orgRepo.CreateOrg(txCtx, org)
		if err != nil {
			return fmt.Errorf("orgsvc: create org: %w", err)
		}

		// Add creator with resolved role (invoking beforeAddMember hook if set)
		creatorMember = &models.Member{
			Base:           coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
			OrganizationID: created.ID,
			UserID:         creatorUserID,
			Role:           creatorRole,
		}
		if s.Config.OrganizationHooks.BeforeAddMember != nil {
			override, hookErr := s.Config.OrganizationHooks.BeforeAddMember(txCtx, orgconfig.BeforeAddMemberData{
				Member:       *creatorMember,
				User:         creatorUser,
				Organization: created,
			})
			if hookErr != nil {
				return hookErr
			}
			if override != nil {
				creatorMember = override
			}
		}
		if _, err := s.memberRepo.CreateMember(txCtx, creatorMember); err != nil {
			return fmt.Errorf("orgsvc: add owner member: %w", err)
		}

		// Step 9: If teams are enabled, handle default team creation
		createdDefaultTeam, err = s.createDefaultTeamTx(txCtx, created, creatorUser, creatorUserID, now)
		return err
	})
	if err != nil {
		return nil, err
	}

	// Step 10: Execute afterAddMember, afterCreateTeam, and afterCreateOrganization lifecycle hooks
	if s.Config.OrganizationHooks.AfterAddMember != nil && creatorMember != nil {
		_ = s.Config.OrganizationHooks.AfterAddMember(ctx, orgconfig.AfterAddMemberData{
			Member:       creatorMember,
			User:         creatorUser,
			Organization: created,
		})
	}
	if s.Config.OrganizationHooks.AfterCreateTeam != nil && createdDefaultTeam != nil {
		_ = s.Config.OrganizationHooks.AfterCreateTeam(ctx, orgconfig.AfterCreateTeamData{
			Team:         createdDefaultTeam,
			User:         creatorUser,
			Organization: created,
		})
	}
	if s.Config.OrganizationHooks.AfterCreateOrganization != nil {
		_ = s.Config.OrganizationHooks.AfterCreateOrganization(ctx, orgconfig.AfterCreateOrgData{
			Organization: created,
			Member:       creatorMember,
			User:         creatorUser,
		})
	}

	return created, nil
}

func (s *OrgService) createDefaultTeamTx(txCtx context.Context, org *models.Organization, user *coremodels.User, userID string, now time.Time) (*models.Team, error) {
	if !s.TeamsEnabled() || s.teamRepo == nil {
		return nil, nil
	}
	defaultTeamEnabled := true
	if s.Config.Teams.DefaultTeam != nil && s.Config.Teams.DefaultTeam.Enabled != nil {
		defaultTeamEnabled = *s.Config.Teams.DefaultTeam.Enabled
	}
	if !defaultTeamEnabled {
		return nil, nil
	}

	teamInput := dtos.CreateTeamInput{
		OrganizationID: org.ID,
		Name:           org.Name,
	}
	if s.Config.OrganizationHooks.BeforeCreateTeam != nil {
		override, hookErr := s.Config.OrganizationHooks.BeforeCreateTeam(txCtx, orgconfig.BeforeCreateTeamData{
			Team:         teamInput,
			User:         user,
			Organization: org,
		})
		if hookErr != nil {
			return nil, hookErr
		}
		if override != nil {
			teamInput = *override
		}
	}

	var createdDefaultTeam *models.Team
	var err error
	if s.Config.Teams.DefaultTeam != nil && s.Config.Teams.DefaultTeam.CustomCreateDefaultTeam != nil {
		createdDefaultTeam, err = s.Config.Teams.DefaultTeam.CustomCreateDefaultTeam(txCtx, org)
		if err != nil {
			return nil, fmt.Errorf("orgsvc: custom create default team: %w", err)
		}
	} else {
		defaultTeam := &models.Team{
			Base:           coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
			Name:           teamInput.Name,
			OrganizationID: org.ID,
		}
		createdDefaultTeam, err = s.teamRepo.CreateTeam(txCtx, defaultTeam)
		if err != nil {
			return nil, fmt.Errorf("orgsvc: create default team: %w", err)
		}
	}

	if createdDefaultTeam != nil && s.teamMemberRepo != nil {
		tm := &models.TeamMember{
			Base:   coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
			TeamID: createdDefaultTeam.ID,
			UserID: userID,
		}
		// a failed insert aborts the transaction (on Postgres the transaction is unusable after it anyway)
		if _, err := s.teamMemberRepo.CreateTeamMember(txCtx, tm); err != nil {
			return nil, fmt.Errorf("orgsvc: add creator to default team: %w", err)
		}
	}
	return createdDefaultTeam, nil
}

func (s *OrgService) GetOrganization(ctx context.Context, orgID string) (*models.Organization, error) {
	org, err := s.orgRepo.GetOrgByID(ctx, orgID)
	if err != nil {
		return nil, orgerrors.ErrOrgNotFound
	}
	return org, nil
}

func (s *OrgService) GetOrganizationBySlug(ctx context.Context, slug string) (*models.Organization, error) {
	org, err := s.orgRepo.GetOrgBySlug(ctx, strings.ToLower(strings.TrimSpace(slug)))
	if err != nil || org == nil {
		return nil, orgerrors.ErrOrgNotFound
	}
	return org, nil
}

func (s *OrgService) CheckSlug(ctx context.Context, slug string) (bool, error) {
	normalized := strings.ToLower(strings.TrimSpace(slug))
	if existing, err := s.orgRepo.GetOrgBySlug(ctx, normalized); err == nil && existing != nil {
		return false, orgerrors.ErrSlugTaken
	}
	return true, nil
}

// legacyOwnerOnly lists the operations goauth's legacy mode reserves for the owner (the same pair
// legacyRole.Allows denies the built-in admin).
func legacyOwnerOnly(resource, action string) bool {
	return resource == "organization" && (action == "delete" || action == "update-role")
}

// isOrgAdmin reports whether the requester may perform resource:action in orgID.
// Legacy mode keeps goauth's owner/admin rule and additionally accepts any role (Config.Roles,
// dynamic DB roles, multi-role strings) granted the permission; better-auth mode checks the
// permission only (better-auth hasPermission).
func (s *OrgService) isOrgAdmin(ctx context.Context, orgID, requestingUserID, resource, action string) bool {
	// Step 1: the requester must be a member of the organization
	requester, err := s.memberRepo.GetMemberByOrgAndUser(ctx, orgID, requestingUserID)
	if err != nil || requester == nil {
		return false
	}
	// Step 2: legacy owner/admin shortcut (multi-role aware). The owner may do everything; the admin
	// may do everything except the owner-only operations (organization:delete, organization:update-role),
	// which fall through to the permission check below (denied for the built-in admin, still grantable
	// through Config.Roles or a dynamic role)
	if !s.Config.BetterAuthMode() {
		for _, r := range access.SplitRoles(string(requester.Role)) {
			if r == string(models.OrgRoleOwner) {
				return true
			}
			if r == string(models.OrgRoleAdmin) && !legacyOwnerOnly(resource, action) {
				return true
			}
		}
	}
	// Step 3: permission check
	ok, err := s.HasPermission(ctx, orgID, string(requester.Role), resource, action)
	return err == nil && ok
}

func (s *OrgService) UpdateOrganization(ctx context.Context, orgID string, input dtos.UpdateOrgInput, requestingUserID string) (*models.Organization, error) {
	// Step 1: Normalize nested Data payload if sent by better-auth/client
	if input.Data != nil {
		if input.Name == nil && input.Data.Name != nil {
			input.Name = input.Data.Name
		}
		if input.Slug == nil && input.Data.Slug != nil {
			input.Slug = input.Data.Slug
		}
		if input.Logo == nil && input.Data.Logo != nil {
			input.Logo = input.Data.Logo
		}
		if input.Metadata == nil && input.Data.Metadata != nil {
			input.Metadata = input.Data.Metadata
		}
		if input.OrgType == nil && input.Data.OrgType != nil {
			input.OrgType = input.Data.OrgType
		}
	}

	// Step 2: Permission check - requester must be an organization admin/owner
	if !s.isOrgAdmin(ctx, orgID, requestingUserID, "organization", "update") {
		return nil, autherr.ErrForbidden
	}

	// Step 2: Fetch requesting user and member for hook context
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	member, _ := s.memberRepo.GetMemberByOrgAndUser(ctx, orgID, requestingUserID)

	// Step 3: Execute beforeUpdateOrganization lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeUpdateOrganization != nil {
		hookData := orgconfig.BeforeUpdateOrgData{
			Organization: input,
			User:         reqUser,
			Member:       member,
		}
		override, err := s.Config.OrganizationHooks.BeforeUpdateOrganization(ctx, hookData)
		if err != nil {
			return nil, err
		}
		if override != nil {
			input = *override
		}
	}

	// Step 4: Build update data dictionary
	data := map[string]interface{}{}
	if input.Name != nil {
		data["Name"] = *input.Name
	}
	if input.Slug != nil {
		slug := strings.ToLower(strings.TrimSpace(*input.Slug))
		if existing, err := s.orgRepo.GetOrgBySlug(ctx, slug); err == nil && existing != nil && existing.ID != orgID {
			return nil, orgerrors.ErrSlugTaken
		}
		data["Slug"] = slug
	}
	if input.Logo != nil {
		data["Logo"] = *input.Logo
	}
	if input.Metadata != nil {
		data["Metadata"] = *input.Metadata
	}
	if input.OrgType != nil {
		data["OrgType"] = input.OrgType
	}
	if len(data) == 0 {
		return s.orgRepo.GetOrgByID(ctx, orgID)
	}

	// Step 5: Perform update in repository
	org, err := s.orgRepo.UpdateOrg(ctx, orgID, data)
	if err != nil {
		return nil, fmt.Errorf("orgsvc: update org: %w", err)
	}

	// Step 6: Execute afterUpdateOrganization lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterUpdateOrganization != nil {
		_ = s.Config.OrganizationHooks.AfterUpdateOrganization(ctx, orgconfig.AfterUpdateOrgData{
			Organization: org,
			User:         reqUser,
			Member:       member,
		})
	}

	return org, nil
}

func (s *OrgService) DeleteOrganization(ctx context.Context, orgID, requestingUserID string) error {
	// Step 1: Check whether organization deletion is disabled in configuration
	if s.Config.DisableOrganizationDeletion {
		return orgerrors.ErrOrganizationDeletionDisabled
	}

	// Step 2: Permission check - requester must be an organization admin/owner
	if !s.isOrgAdmin(ctx, orgID, requestingUserID, "organization", "delete") {
		return autherr.ErrForbidden
	}

	// Step 3: Fetch organization and user details for hook context
	org, err := s.orgRepo.GetOrgByID(ctx, orgID)
	if err != nil || org == nil {
		return orgerrors.ErrOrgNotFound
	}
	var reqUser *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		reqUser, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}

	// Step 4: Execute beforeDeleteOrganization lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeDeleteOrganization != nil {
		if err := s.Config.OrganizationHooks.BeforeDeleteOrganization(ctx, orgconfig.BeforeDeleteOrgData{
			Organization: org,
			User:         reqUser,
		}); err != nil {
			return err
		}
	}

	// Step 5: Remember which live sessions (database and secondary storage) have this organization active;
	// the lists cannot be built once the members are gone
	affected := s.sessionsWithActiveOrg(ctx, orgID)

	// Step 6: Delete organization from repository (this also clears the active organization on every
	// session row in the database, there is no session -> organization foreign key to do it)
	if err := s.orgRepo.DeleteOrg(ctx, orgID); err != nil {
		return err
	}

	// Step 7: Clear the active organization on the remembered sessions through the session manager so the
	// copies held in secondary storage (sessions kept only there, and caches) stop pointing at the deleted
	// organization. The organization is already gone, so a failure is logged instead of failing the request.
	s.clearActiveOrgOnSessions(ctx, orgID, affected)

	// Step 8: Invalidate cached dynamic roles
	s.invalidateRoleCache(ctx, orgID)

	// Step 9: Execute afterDeleteOrganization lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterDeleteOrganization != nil {
		_ = s.Config.OrganizationHooks.AfterDeleteOrganization(ctx, orgconfig.AfterDeleteOrgData{
			Organization: org,
			User:         reqUser,
		})
	}

	return nil
}

// sessionsWithActiveOrg returns the session tokens (of the organization's members) that have orgID, or one
// of its teams, active. Sessions of users who already left the organization cannot be enumerated here; their
// database rows are cleared by the repository and their secondary storage copies are not reachable.
func (s *OrgService) sessionsWithActiveOrg(ctx context.Context, orgID string) []string {
	if s.sessionMgr == nil {
		return nil
	}
	// Step 1: the organization's team IDs
	teamIDs := map[string]bool{}
	if s.teamRepo != nil {
		for offset := 0; ; offset += orgBatch {
			teams, _, err := s.teamRepo.ListTeamsByOrgID(ctx, orgID, models.Pagination{Limit: orgBatch, Offset: offset})
			if err != nil {
				slog.WarnContext(ctx, "orgsvc: list teams of deleted organization", "organizationId", orgID, "error", err)
				break
			}
			for _, t := range teams {
				teamIDs[t.ID] = true
			}
			if len(teams) < orgBatch {
				break
			}
		}
	}
	// Step 2: every member's live sessions that point at the organization or one of its teams
	var tokens []string
	for offset := 0; ; offset += orgBatch {
		members, _, err := s.memberRepo.ListMembersByOrgID(ctx, orgID, models.Pagination{Limit: orgBatch, Offset: offset})
		if err != nil {
			slog.WarnContext(ctx, "orgsvc: list members of deleted organization", "organizationId", orgID, "error", err)
			break
		}
		for _, m := range members {
			list, err := s.sessionMgr.List(ctx, m.UserID)
			if err != nil {
				slog.WarnContext(ctx, "orgsvc: list sessions of organization member", "userId", m.UserID, "error", err)
				continue
			}
			for _, sd := range list {
				inOrg := sd.ActiveOrganizationID != nil && *sd.ActiveOrganizationID == orgID
				inTeam := sd.ActiveTeamID != nil && teamIDs[*sd.ActiveTeamID]
				if (inOrg || inTeam) && sd.Token != "" {
					tokens = append(tokens, sd.Token)
				}
			}
		}
		if len(members) < orgBatch {
			break
		}
	}
	return tokens
}

// orgBatch is the page size used when walking an organization's members and teams.
const orgBatch = 200

// clearActiveOrgOnSessions sets the active organization, its role and type, and the active team of the given
// sessions to NULL (nil), updating the database row and the secondary storage copy.
func (s *OrgService) clearActiveOrgOnSessions(ctx context.Context, orgID string, tokens []string) {
	for _, tok := range tokens {
		sw, err := s.sessionMgr.Get(ctx, tok)
		if err != nil || sw == nil {
			continue // revoked or expired in the meantime
		}
		// Update (not UpdatePatch) is used because a patch cannot set a field to NULL. The team always goes
		// (it belongs to the deleted organization); the organization fields only when it is the active one.
		data := map[string]any{"ActiveTeamID": (*string)(nil)}
		if sameOrgID(sw.Session.ActiveOrganizationID, &orgID) {
			data["ActiveOrganizationID"] = (*string)(nil)
			data["ActiveOrganizationRole"] = (*string)(nil)
			data["ActiveOrganizationType"] = (*string)(nil)
		}
		_, err = s.sessionMgr.Update(ctx, sw, data)
		if err != nil {
			slog.WarnContext(ctx, "orgsvc: clear active organization on session of deleted organization",
				"organizationId", orgID, "sessionId", sw.Session.ID, "error", err)
		}
	}
}

func (s *OrgService) ListOrganizations(ctx context.Context, userID string) ([]models.Organization, error) {
	return s.orgRepo.ListOrgsByUserID(ctx, userID)
}

// ─── Active Organization ──────────────────────────────────────────────────────

func (s *OrgService) SetActiveOrganization(ctx context.Context, sessionID string, orgID *string, userId, role string) (*authdtos.SessionWithUser, error) {
	var member *models.Member
	var orgRole *string
	var orgType *string

	// Step 1: If an orgID is provided, validate existence, status, and user membership
	if orgID != nil && *orgID != "" {
		// Step 1a: Verify org exists and is active before allowing it to be set
		org, err := s.orgRepo.GetOrgByID(ctx, *orgID)
		if err != nil || org == nil {
			return nil, orgerrors.ErrOrgNotFound
		}
		switch org.Status {
		case models.OrgStatusPending:
			return nil, orgerrors.ErrOrgPending
		case models.OrgStatusSuspended:
			return nil, orgerrors.ErrOrgSuspended
		case models.OrgStatusInactive:
			return nil, orgerrors.ErrOrgNotActive
		}

		// Step 1b: Verify user is a member of the organization and resolve their role & org type
		member, err = s.memberRepo.GetMemberByOrgAndUser(ctx, *orgID, userId)
		if err != nil {
			return nil, err
		}
		if member == nil {
			return nil, orgerrors.ErrMemberNotFound
		}
		r := member.Role.Str()
		orgRole = &r
		orgType = org.OrgType
	}

	// Step 2: Build update payload containing ActiveOrganizationID, ActiveOrganizationRole, and ActiveOrganizationType
	data := map[string]any{
		"ActiveOrganizationID":   orgID,
		"ActiveOrganizationRole": orgRole,
		"ActiveOrganizationType": orgType,
	}

	var updatedSession *authdtos.SessionWithUser

	// Step 3: Better-Auth flow - update session via normal session service (L1 memory / Redis cache + DB).
	// sessionID may be the session token (required for sessions kept only in secondary storage) or id.
	if sw := s.loadSession(ctx, sessionID, userId); sw != nil {
		// switching to another organization drops the active team (it belongs to the previous organization)
		if !sameOrgID(sw.Session.ActiveOrganizationID, orgID) {
			data["ActiveTeamID"] = (*string)(nil)
		}
		updatedSession, _ = s.sessionMgr.Update(ctx, sw, data)
	}

	// Step 4: Direct DB fallback update if session manager is unavailable (or could not update the session)
	if updatedSession == nil {
		if sRepo, ok := s.userRepo.(repo_interfaces.ISessionRepo); ok && sessionID != "" {
			// only the caller's own session row
			if dbSess, err := sRepo.FindSessionByID(ctx, sessionID); err != nil || dbSess == nil || dbSess.UserID != userId {
				return nil, fmt.Errorf("orgsvc: failed to update active organization on session")
			} else if !sameOrgID(dbSess.ActiveOrganizationID, orgID) {
				// switching to another organization drops the active team
				data["ActiveTeamID"] = (*string)(nil)
			}
			sess, err := sRepo.UpdateSession(ctx, sessionID, data)
			if err == nil && sess != nil {
				user, _ := s.userRepo.FindUserByID(ctx, userId)
				updatedSession = &authdtos.SessionWithUser{
					Session: authdtos.SessionFromModel(sess),
					User:    authdtos.UserFromModel(user),
				}
			}
		}
	}

	if updatedSession == nil {
		return nil, fmt.Errorf("orgsvc: failed to update active organization on session")
	}

	// Step 5: Trigger active organization changed hook if configured (only once the session was updated, N14)
	if s.hooks != nil && orgID != nil && *orgID != "" {
		_ = s.hooks.TriggerActiveOrgChanged(ctx, userId, *orgID)
	}

	return updatedSession, nil
}

// sameOrgID reports whether two optional organization IDs name the same organization (nil and "" both mean
// "no organization").
func sameOrgID(a, b *string) bool {
	av, bv := "", ""
	if a != nil {
		av = *a
	}
	if b != nil {
		bv = *b
	}
	return av == bv
}

// ─── Admin Org Management ─────────────────────────────────────────────────────

// AdminCreateOrganization creates an active organization immediately on behalf of a system administrator.
// Optionally assigns ownership to input.OwnerUserID (defaulting to requestingAdminID).
func (s *OrgService) AdminCreateOrganization(ctx context.Context, requestingAdminID string, input dtos.AdminCreateOrgInput) (*models.Organization, error) {
	// Step 1: Resolve target owner user ID (defaults to requesting admin)
	ownerID := strings.TrimSpace(input.OwnerUserID)
	if ownerID == "" {
		ownerID = requestingAdminID
	}
	var ownerUser *coremodels.User
	if s.userRepo != nil && ownerID != "" {
		u, err := s.userRepo.FindUserByID(ctx, ownerID)
		if err != nil || u == nil {
			return nil, autherr.ErrUserNotFound
		}
		ownerUser = u
	}

	// Step 2: Execute beforeCreateOrganization hook if configured
	createInput := input.CreateOrgInput
	if s.Config.OrganizationHooks.BeforeCreateOrganization != nil {
		override, err := s.Config.OrganizationHooks.BeforeCreateOrganization(ctx, orgconfig.BeforeCreateOrgData{
			Organization: createInput,
			User:         ownerUser,
		})
		if err != nil {
			return nil, err
		}
		if override != nil {
			createInput = *override
		}
	}

	// Step 3: Validate slug uniqueness
	slug := strings.ToLower(strings.TrimSpace(createInput.Slug))
	if existing, err := s.orgRepo.GetOrgBySlug(ctx, slug); err == nil && existing != nil {
		return nil, orgerrors.ErrSlugTaken
	}

	// Step 4: Resolve creator role and create active organization + owner membership in transaction
	creatorRole := models.OrgRoleOwner
	if s.Config.CreatorRole != "" {
		creatorRole = models.OrgMemberRole(s.Config.CreatorRole)
	}
	now := coremodels.TimeNow()
	org := &models.Organization{
		Base:      coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
		Name:      createInput.Name,
		Slug:      slug,
		Logo:      createInput.Logo,
		Metadata:  createInput.Metadata,
		CreatedBy: ownerID,
		Status:    models.OrgStatusActive,
		OrgType:   createInput.OrgType,
	}
	var created *models.Organization
	var creatorMember *models.Member
	var createdDefaultTeam *models.Team
	err := s.transaction(ctx, func(txCtx context.Context) error {
		var err error
		created, err = s.orgRepo.CreateOrg(txCtx, org)
		if err != nil {
			return fmt.Errorf("orgsvc: admin create org: %w", err)
		}
		creatorMember = &models.Member{
			Base:           coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
			OrganizationID: created.ID,
			UserID:         ownerID,
			Role:           creatorRole,
		}
		if s.Config.OrganizationHooks.BeforeAddMember != nil {
			override, hookErr := s.Config.OrganizationHooks.BeforeAddMember(txCtx, orgconfig.BeforeAddMemberData{
				Member:       *creatorMember,
				User:         ownerUser,
				Organization: created,
			})
			if hookErr != nil {
				return hookErr
			}
			if override != nil {
				creatorMember = override
			}
		}
		if _, err := s.memberRepo.CreateMember(txCtx, creatorMember); err != nil {
			return fmt.Errorf("orgsvc: admin add owner member: %w", err)
		}

		// Create default team when Teams are enabled
		createdDefaultTeam, err = s.createDefaultTeamTx(txCtx, created, ownerUser, ownerID, now)
		return err
	})
	if err != nil {
		return nil, err
	}

	// Step 5: Fire afterAddMember, afterCreateTeam, and afterCreateOrganization lifecycle hooks if configured
	if s.Config.OrganizationHooks.AfterAddMember != nil && creatorMember != nil {
		_ = s.Config.OrganizationHooks.AfterAddMember(ctx, orgconfig.AfterAddMemberData{
			Member:       creatorMember,
			User:         ownerUser,
			Organization: created,
		})
	}
	if s.Config.OrganizationHooks.AfterCreateTeam != nil && createdDefaultTeam != nil {
		_ = s.Config.OrganizationHooks.AfterCreateTeam(ctx, orgconfig.AfterCreateTeamData{
			Team:         createdDefaultTeam,
			User:         ownerUser,
			Organization: created,
		})
	}
	if s.Config.OrganizationHooks.AfterCreateOrganization != nil {
		_ = s.Config.OrganizationHooks.AfterCreateOrganization(ctx, orgconfig.AfterCreateOrgData{
			Organization: created,
			Member:       creatorMember,
			User:         ownerUser,
		})
	}
	return created, nil
}

// AdminApproveOrg approves a pending organization, setting its status to active.
func (s *OrgService) AdminApproveOrg(ctx context.Context, orgID string) (*models.Organization, error) {
	org, err := s.orgRepo.GetOrgByID(ctx, orgID)
	if err != nil || org == nil {
		return nil, orgerrors.ErrOrgNotFound
	}
	if org.Status != models.OrgStatusPending {
		return nil, autherr.New("ORG_NOT_PENDING", "Organization is not pending approval", 400)
	}
	return s.orgRepo.UpdateOrg(ctx, orgID, map[string]interface{}{"Status": string(models.OrgStatusActive)})
}

// AdminBlockOrg suspends an organization and merges blockReason into JSON Metadata without clobbering existing fields.
func (s *OrgService) AdminBlockOrg(ctx context.Context, orgID, reason string) (*models.Organization, error) {
	org, err := s.orgRepo.GetOrgByID(ctx, orgID)
	if err != nil || org == nil {
		return nil, orgerrors.ErrOrgNotFound
	}
	updates := map[string]interface{}{"Status": string(models.OrgStatusSuspended)}
	if reason != "" {
		metaMap := map[string]any{}
		if org.Metadata != nil && strings.TrimSpace(*org.Metadata) != "" {
			if unmarshalErr := json.Unmarshal([]byte(*org.Metadata), &metaMap); unmarshalErr != nil {
				metaMap = map[string]any{"rawMetadata": *org.Metadata}
			}
		}
		metaMap["blockReason"] = reason
		if encoded, marshalErr := json.Marshal(metaMap); marshalErr == nil {
			updates["Metadata"] = string(encoded)
		}
	}
	return s.orgRepo.UpdateOrg(ctx, orgID, updates)
}

// AdminUnblockOrg re-activates a suspended or inactive organization.
func (s *OrgService) AdminUnblockOrg(ctx context.Context, orgID string) (*models.Organization, error) {
	org, err := s.orgRepo.GetOrgByID(ctx, orgID)
	if err != nil || org == nil {
		return nil, orgerrors.ErrOrgNotFound
	}
	return s.orgRepo.UpdateOrg(ctx, orgID, map[string]interface{}{"Status": string(models.OrgStatusActive)})
}

// AdminListOrganizations returns all organizations, optionally filtered by status.
func (s *OrgService) AdminListOrganizations(ctx context.Context, status *models.OrgStatus, pagi models.Pagination) ([]models.Organization, int64, error) {
	return s.orgRepo.ListAllOrgs(ctx, status, pagi)
}

// AdminSearchOrganizations returns organizations filtered by optional status and name/slug search query.
func (s *OrgService) AdminSearchOrganizations(ctx context.Context, status *models.OrgStatus, query string, pagi models.Pagination) ([]models.Organization, int64, error) {
	return s.orgRepo.SearchAllOrgs(ctx, status, query, pagi)
}

// ─── Dynamic Role Caching Helpers (Phase 6 Architecture) ─────────────────────

func (s *OrgService) getL1Roles(orgID string) (map[string]*models.OrganizationRole, bool) {
	val, ok := s.l1Roles.Load(orgID)
	if !ok {
		return nil, false
	}
	item, ok := val.(*l1RoleCacheItem)
	if !ok || item == nil {
		return nil, false
	}
	if time.Now().After(item.expiresAt) {
		s.l1Roles.Delete(orgID)
		return nil, false
	}
	return item.roles, true
}

func (s *OrgService) setL1Roles(orgID string, roles map[string]*models.OrganizationRole) {
	ttl := s.l1CacheTTL()
	s.l1Roles.Store(orgID, &l1RoleCacheItem{
		roles:     roles,
		expiresAt: time.Now().Add(ttl),
	})
}

func (s *OrgService) deleteL1Roles(orgID string) {
	s.l1Roles.Delete(orgID)
}

func (s *OrgService) roleCacheTTL() time.Duration {
	if s.Config.DynamicAccessControl != nil && s.Config.DynamicAccessControl.CacheTTL > 0 {
		return s.Config.DynamicAccessControl.CacheTTL
	}
	return 30 * time.Minute
}

func (s *OrgService) l1CacheTTL() time.Duration {
	if s.Config.DynamicAccessControl != nil && s.Config.DynamicAccessControl.L1CacheTTL > 0 {
		return s.Config.DynamicAccessControl.L1CacheTTL
	}
	return 1 * time.Minute
}

func (s *OrgService) isRoleCacheEnabled() bool {
	if s.Config.DynamicAccessControl == nil {
		return false
	}
	if s.Config.DynamicAccessControl.CacheRoles != nil {
		return *s.Config.DynamicAccessControl.CacheRoles
	}
	return true
}

func (s *OrgService) invalidateRoleCache(ctx context.Context, orgID string) {
	s.deleteL1Roles(orgID)
	if s.secStorage != nil && orgID != "" {
		cacheKey := fmt.Sprintf("goauth:org:%s:roles", orgID)
		_ = s.secStorage.Delete(ctx, cacheKey)
	}
}

func (s *OrgService) getOrgRolesCached(ctx context.Context, orgID string) (map[string]*models.OrganizationRole, error) {
	// Step 1: Check L1 local in-memory cache (<50ns sub-microsecond latency); CacheRoles=false disables it
	cacheEnabled := s.isRoleCacheEnabled()
	if cacheEnabled {
		if cached, ok := s.getL1Roles(orgID); ok && cached != nil {
			return cached, nil
		}
	}

	// Step 2: Check L2 secondary storage (Redis / Memory storage)
	if s.secStorage != nil && s.isRoleCacheEnabled() && orgID != "" {
		cacheKey := fmt.Sprintf("goauth:org:%s:roles", orgID)
		val, exists, err := s.secStorage.Get(ctx, cacheKey)
		if err == nil && exists && val != nil {
			if roles, err := unmarshalCachedRoles(val); err == nil && len(roles) > 0 {
				s.setL1Roles(orgID, roles)
				return roles, nil
			}
		}
	}

	// Step 3: L3 fallback to Database
	if s.orgRoleRepo == nil {
		return make(map[string]*models.OrganizationRole), nil
	}
	dbRoles, err := s.orgRoleRepo.ListRolesByOrgID(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("orgsvc: list roles from db: %w", err)
	}

	rolesMap := make(map[string]*models.OrganizationRole, len(dbRoles))
	for i := range dbRoles {
		r := dbRoles[i]
		rolesMap[r.Role] = &r
	}

	// Step 4: Populate L1 and L2 caches (only when role caching is enabled)
	if cacheEnabled {
		s.setL1Roles(orgID, rolesMap)
	}
	if s.secStorage != nil && s.isRoleCacheEnabled() && orgID != "" {
		cacheKey := fmt.Sprintf("goauth:org:%s:roles", orgID)
		if jsonBytes, err := json.Marshal(rolesMap); err == nil {
			_ = s.secStorage.Set(ctx, cacheKey, string(jsonBytes), s.roleCacheTTL())
		}
	}

	return rolesMap, nil
}

func unmarshalCachedRoles(val any) (map[string]*models.OrganizationRole, error) {
	switch v := val.(type) {
	case map[string]*models.OrganizationRole:
		return v, nil
	case string:
		var m map[string]*models.OrganizationRole
		if err := json.Unmarshal([]byte(v), &m); err != nil {
			return nil, err
		}
		return m, nil
	case []byte:
		var m map[string]*models.OrganizationRole
		if err := json.Unmarshal(v, &m); err != nil {
			return nil, err
		}
		return m, nil
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return nil, err
		}
		var m map[string]*models.OrganizationRole
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		return m, nil
	}
}
