package orgsvc

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	coremodels "github.com/better-go-auth/goauth/src/models"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/better-go-auth/goauth/src/plugins/org/dtos"
	"github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
	orgrepo "github.com/better-go-auth/goauth/src/plugins/org/repository"
)

// ─── Invitations ─────────────────────────────────────────────────────────────

func (s *OrgService) InviteMember(ctx context.Context, inviterID string, input dtos.InviteMemberInput) (*models.Invitation, error) {
	// Step 1: Ensure organization exists and is active (pending or suspended orgs cannot invite members)
	org, err := s.orgRepo.GetOrgByID(ctx, input.OrganizationID)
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

	// Step 2: Fetch inviter user and member details for context
	var inviterUser *coremodels.User
	if s.userRepo != nil && inviterID != "" {
		inviterUser, _ = s.userRepo.FindUserByID(ctx, inviterID)
	}
	inviterMember, _ := s.memberRepo.GetMemberByOrgAndUser(ctx, input.OrganizationID, inviterID)

	// Step 3: Execute beforeCreateInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeCreateInvitation != nil {
		hookData := orgconfig.BeforeCreateInvitationData{
			Invitation:   input,
			Inviter:      inviterUser,
			Organization: org,
		}
		override, err := s.Config.OrganizationHooks.BeforeCreateInvitation(ctx, hookData)
		if err != nil {
			return nil, err
		}
		if override != nil {
			input = *override
		}
	}

	// Step 3b: The inviter must be a member allowed to invite (also for direct Go callers)
	if inviterMember != nil && inviterMember.OrganizationID != input.OrganizationID {
		// the hook moved the invitation to another organization
		inviterMember, _ = s.memberRepo.GetMemberByOrgAndUser(ctx, input.OrganizationID, inviterID)
	}
	if inviterMember == nil {
		return nil, orgerrors.ErrNotAMemberOfThisOrganization
	}
	if !s.isOrgAdmin(ctx, input.OrganizationID, inviterID, "invitation", "create") {
		return nil, orgerrors.ErrNotAllowedToInviteUsers
	}

	// Step 3c: The role must exist, and only creator-role holders may invite with the creator role (N3)
	if err := s.validateRoles(ctx, input.OrganizationID, string(input.Role)); err != nil {
		return nil, err
	}
	if err := s.checkRoleAssignment(inviterMember, nil, string(input.Role), orgerrors.ErrNotAllowedToInviteWithRole); err != nil {
		return nil, err
	}

	// Step 3d: A team must belong to this organization (no cross-tenant team injection)
	var teamID *string
	if s.TeamsEnabled() && input.TeamID != nil && *input.TeamID != "" {
		if s.teamRepo == nil {
			return nil, orgerrors.ErrTeamNotFound
		}
		team, err := s.teamRepo.GetTeamByID(ctx, *input.TeamID)
		if err != nil || team == nil || team.OrganizationID != input.OrganizationID {
			return nil, orgerrors.ErrTeamNotFound
		}
		teamID = input.TeamID
	}

	// Step 4: Check if user is already a member
	user, _ := s.userRepo.FindUserByEmail(ctx, strings.ToLower(input.Email))
	if user != nil {
		if m, err := s.memberRepo.GetMemberByOrgAndUser(ctx, input.OrganizationID, user.ID); err == nil && m != nil {
			return nil, orgerrors.ErrAlreadyMember
		}
	}

	// Step 5: Limits, re-invite handling and insert run in one transaction with the organization locked
	var created *models.Invitation
	err = s.transaction(ctx, func(txCtx context.Context) error {
		if err := s.lockOrg(txCtx, input.OrganizationID); err != nil {
			return err
		}

		// Step 5a: Check organization membership limit (a failing count is an error, never "no limit")
		if err := s.checkMembershipLimit(txCtx, inviterUser, org); err != nil {
			return err
		}

		// Step 5b: Check pending invitation limit (matches Better Auth findPendingInvitations)
		invLimit := defaultOrgLimit
		if s.Config.InvitationLimit != nil {
			invLimit = *s.Config.InvitationLimit
		}
		if s.Config.InvitationLimitFn != nil {
			fnLimit, err := s.Config.InvitationLimitFn(txCtx, orgconfig.InvitationLimitData{
				User:         inviterUser,
				Organization: org,
				Member:       inviterMember,
			})
			if err != nil {
				return err
			}
			invLimit = fnLimit
		}
		if invLimit > 0 {
			invCount, err := s.inviteRepo.CountPendingInvitationsByOrgID(txCtx, input.OrganizationID)
			if err != nil {
				return fmt.Errorf("orgsvc: count pending invitations: %w", err)
			}
			if int(invCount) >= invLimit {
				return orgerrors.ErrInvitationLimitReached
			}
		}

		// Step 6: Handle existing pending invitation according to CancelPendingInvitationsOnReInvite
		if existing, err := s.inviteRepo.GetInvitationByOrgAndEmail(txCtx, input.OrganizationID, input.Email); err == nil && existing != nil && existing.Status == models.InvitationPending {
			cancelOnReInvite := false
			if s.Config.CancelPendingInvitationsOnReInvite != nil {
				cancelOnReInvite = *s.Config.CancelPendingInvitationsOnReInvite
			}
			if cancelOnReInvite {
				_, err = s.inviteRepo.UpdateInvitation(txCtx, existing.ID, map[string]interface{}{"Status": string(models.InvitationCanceled)})
				if err != nil {
					return fmt.Errorf("orgsvc: cancel existing invitation: %w", err)
				}
			} else {
				return orgerrors.ErrPendingInvitationExists
			}
		}

		// Step 7: Calculate expiration duration using InvitationExpiresIn (default 48 hours)
		expiresIn := 48 * time.Hour
		if s.Config.InvitationExpiresIn > 0 {
			expiresIn = s.Config.InvitationExpiresIn
		}

		// Step 8: Persist the invitation
		now := time.Now().UTC()
		inv := &models.Invitation{
			Base:           coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
			OrganizationID: input.OrganizationID,
			InviterID:      inviterID,
			Email:          strings.ToLower(input.Email),
			Role:           input.Role,
			TeamID:         teamID,
			Status:         models.InvitationPending,
			ExpiresAt:      now.Add(expiresIn),
		}
		var err error
		created, err = s.inviteRepo.CreateInvitation(txCtx, inv)
		if err != nil {
			return fmt.Errorf("orgsvc: create invitation: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Step 9: Execute afterCreateInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterCreateInvitation != nil {
		_ = s.Config.OrganizationHooks.AfterCreateInvitation(ctx, orgconfig.AfterCreateInvitationData{
			Invitation:   created,
			Inviter:      inviterUser,
			Organization: org,
		})
	}

	// Step 10: Send invitation email using configured email sender
	inviterMemberVal := models.Member{}
	if inviterMember != nil {
		inviterMemberVal = *inviterMember
	}
	// the invitation row is already stored; the send runs inline or in the background (GoAuth.SendEmailAsync)
	if s.Config.SendInvitationEmail != nil {
		in := orgconfig.SendInvitationInput{
			ID:           created.ID,
			Role:         string(created.Role),
			Email:        created.Email,
			Organization: *org,
			Invitation:   *created,
			Inviter:      inviterMemberVal,
			InviterUser:  inviterUser,
		}
		s.deliver(ctx, "org-invitation", func(bg context.Context) error {
			return s.Config.SendInvitationEmail(bg, in)
		})
	} else if s.Config.SendOrgInvitation != nil {
		inviterName := ""
		orgName := ""
		if inviterUser != nil {
			inviterName = inviterUser.GetFullname()
		}
		if org != nil {
			orgName = org.Name
		}
		inviteURL := fmt.Sprintf("%s%s/organization/accept-invitation?invitationId=%s", s.Cfg.BaseURL, s.Cfg.BasePath, created.ID)
		to := input.Email
		s.deliver(ctx, "org-invitation", func(bg context.Context) error {
			return s.Config.SendOrgInvitation(bg, to, inviterName, orgName, inviteURL)
		})
	}

	return created, nil
}

// UserEmail returns the email of userID (empty when the user has none).
func (s *OrgService) UserEmail(ctx context.Context, userID string) (string, error) {
	user, err := s.userRepo.FindUserByID(ctx, userID)
	if err != nil || user == nil {
		return "", autherr.ErrUserNotFound
	}
	return user.GetEmail(), nil
}

func (s *OrgService) GetInvitation(ctx context.Context, invitationID string) (*models.Invitation, error) {
	inv, err := s.inviteRepo.GetInvitationByID(ctx, invitationID)
	if err != nil {
		return nil, orgerrors.ErrInvitationNotFound
	}
	return inv, nil
}

// GetInvitationForUser fetches an invitation and enforces RequireEmailVerificationOnInvitation when applicable.
func (s *OrgService) GetInvitationForUser(ctx context.Context, invitationID, requestingUserID string) (*models.Invitation, error) {
	// Step 1: Fetch invitation record
	inv, err := s.inviteRepo.GetInvitationByID(ctx, invitationID)
	if err != nil || inv == nil {
		return nil, orgerrors.ErrInvitationNotFound
	}
	// Step 2: Check email verification requirement if caller is the recipient
	if s.Config.RequireEmailVerificationOnInvitation && s.userRepo != nil && requestingUserID != "" {
		if user, err := s.userRepo.FindUserByID(ctx, requestingUserID); err == nil && user != nil {
			if strings.EqualFold(user.Email, inv.Email) && !user.EmailVerified {
				return nil, orgerrors.ErrEmailVerificationRequired
			}
		}
	}
	return inv, nil
}

func (s *OrgService) AcceptInvitation(ctx context.Context, invitationID, userID string) error {
	// Step 1: Fetch invitation and validate pending status and expiration
	inv, err := s.inviteRepo.GetInvitationByID(ctx, invitationID)
	if err != nil || inv == nil {
		return orgerrors.ErrInvitationNotFound
	}
	if inv.Status != models.InvitationPending {
		return orgerrors.ErrInvitationAlreadyUsed
	}
	if time.Now().After(inv.ExpiresAt) {
		return orgerrors.ErrInvitationExpired
	}

	// Step 2: Fetch accepting user and verify email
	user, err := s.userRepo.FindUserByID(ctx, userID)
	if err != nil || user == nil {
		return autherr.ErrUserNotFound
	}
	if user.Email == "" || !strings.EqualFold(user.Email, inv.Email) {
		return autherr.ErrForbidden
	}

	// Step 3: Require email verification on invitation if enabled in config
	if s.Config.RequireEmailVerificationOnInvitation && !user.EmailVerified {
		return orgerrors.ErrEmailVerificationRequired
	}

	// Step 4: Fetch organization details (only active organizations admit members)
	org, err := s.orgRepo.GetOrgByID(ctx, inv.OrganizationID)
	if err != nil || org == nil {
		return orgerrors.ErrOrgNotFound
	}
	switch org.Status {
	case models.OrgStatusPending:
		return orgerrors.ErrOrgPending
	case models.OrgStatusSuspended:
		return orgerrors.ErrOrgSuspended
	case models.OrgStatusInactive:
		return orgerrors.ErrOrgNotActive
	}

	// Step 4b: A creator-role invitation is honoured only while its inviter still holds the creator role
	// (invitations created before the invite-time guard existed could carry an escalation)
	if s.isCreator(string(inv.Role)) {
		inviter, err := s.memberRepo.GetMemberByOrgAndUser(ctx, inv.OrganizationID, inv.InviterID)
		if err != nil || inviter == nil || !s.isCreator(string(inviter.Role)) {
			return orgerrors.ErrNotAllowedToInviteWithRole
		}
	}

	// Step 5: Execute beforeAcceptInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeAcceptInvitation != nil {
		if err := s.Config.OrganizationHooks.BeforeAcceptInvitation(ctx, orgconfig.BeforeAcceptInvitationData{
			Invitation:   inv,
			User:         user,
			Organization: org,
		}); err != nil {
			return err
		}
	}

	// Step 6: Prepare member record and execute beforeAddMember hook if configured
	now := time.Now().UTC()
	member := &models.Member{
		Base:           coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
		OrganizationID: inv.OrganizationID,
		UserID:         userID,
		Role:           inv.Role,
	}
	if s.Config.OrganizationHooks.BeforeAddMember != nil {
		override, err := s.Config.OrganizationHooks.BeforeAddMember(ctx, orgconfig.BeforeAddMemberData{
			Member:       *member,
			User:         user,
			Organization: org,
		})
		if err != nil {
			return err
		}
		if override != nil {
			member = override
		}
	}

	// Step 7: Claim the invitation, check the limit and add the member inside one transaction
	var createdMember *models.Member
	err = s.transaction(ctx, func(txCtx context.Context) error {
		// Step 7a: Lock the organization so the membership count and the insert are not interleaved
		if err := s.lockOrg(txCtx, inv.OrganizationID); err != nil {
			return err
		}

		// Step 7b: Move the invitation pending -> accepted; a concurrent accept that got there first wins
		if err := s.claimInvitation(txCtx, invitationID, userID); err != nil {
			return err
		}

		// Step 7c: One membership per user and organization
		if m, err := s.memberRepo.GetMemberByOrgAndUser(txCtx, inv.OrganizationID, userID); err == nil && m != nil {
			return orgerrors.ErrAlreadyMember
		}

		// Step 7d: Check membership limit before admitting new member (fails closed on count errors)
		if err := s.checkMembershipLimit(txCtx, user, org); err != nil {
			return err
		}

		// Step 7e: Add the member (the unique member index catches a race the check above missed)
		var err error
		createdMember, err = s.memberRepo.CreateMember(txCtx, member)
		if err != nil {
			if isDuplicateMember(err) {
				return orgerrors.ErrAlreadyMember
			}
			return fmt.Errorf("orgsvc: add member on accept: %w", err)
		}

		// Step 7f: If invitation includes a TeamID and teams are enabled, add member to that team
		// (only a team of this organization; errors abort the transaction instead of being dropped)
		if s.TeamsEnabled() && inv.TeamID != nil && *inv.TeamID != "" && s.teamMemberRepo != nil && s.teamRepo != nil {
			team, err := s.teamRepo.GetTeamByID(txCtx, *inv.TeamID)
			if err != nil || team == nil || team.OrganizationID != inv.OrganizationID {
				slog.WarnContext(ctx, "orgsvc: invitation team is missing or belongs to another organization; member added without it",
					"invitationId", inv.ID, "teamId", *inv.TeamID)
				return nil
			}
			tmNow := time.Now().UTC()
			if _, err := s.teamMemberRepo.CreateTeamMember(txCtx, &models.TeamMember{
				Base:   coremodels.Base{ID: coremodels.NewID(), CreatedAt: tmNow, UpdatedAt: tmNow},
				TeamID: *inv.TeamID,
				UserID: userID,
			}); err != nil {
				return fmt.Errorf("orgsvc: add team member on accept: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Step 8: Execute afterAddMember lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterAddMember != nil {
		_ = s.Config.OrganizationHooks.AfterAddMember(ctx, orgconfig.AfterAddMemberData{
			Member:       createdMember,
			User:         user,
			Organization: org,
		})
	}

	// Step 9: Execute afterAcceptInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterAcceptInvitation != nil {
		_ = s.Config.OrganizationHooks.AfterAcceptInvitation(ctx, orgconfig.AfterAcceptInvitationData{
			Invitation:   inv,
			Member:       createdMember,
			User:         user,
			Organization: org,
		})
	}

	return nil
}

// claimInvitation atomically moves invitationID from pending to accepted inside the transaction in ctx
// (UPDATE ... WHERE id = ? AND status = 'pending'); it fails with INVITATION_ALREADY_USED when no row changed.
func (s *OrgService) claimInvitation(ctx context.Context, invitationID, userID string) error {
	// Step 1: the accepted fields
	data := map[string]interface{}{
		"Status":       string(models.InvitationAccepted),
		"AcceptedByID": userID,
		"AcceptedAt":   time.Now().UTC(),
	}
	// Step 2: move it out of pending
	return s.transitionPending(ctx, invitationID, data)
}

// transitionPending applies data (a new Status plus its fields) to invitationID only while the invitation is
// still pending: a conditional UPDATE ... WHERE status = 'pending' when the repository supports it, else a
// re-read followed by the update. It fails with INVITATION_ALREADY_USED when the invitation was no longer
// pending, so two concurrent accept / reject / cancel calls cannot both win.
func (s *OrgService) transitionPending(ctx context.Context, invitationID string, data map[string]interface{}) error {
	// Step 1: conditional update when the repository supports it
	if u, ok := s.inviteRepo.(orgrepo.IInvitationStatusUpdater); ok {
		changed, err := u.UpdateInvitationIfStatus(ctx, invitationID, models.InvitationPending, data)
		if err != nil {
			return fmt.Errorf("orgsvc: update invitation status: %w", err)
		}
		if !changed {
			return orgerrors.ErrInvitationAlreadyUsed
		}
		return nil
	}
	// Step 2: fallback: re-read inside the transaction, then update
	current, err := s.inviteRepo.GetInvitationByID(ctx, invitationID)
	if err != nil || current == nil {
		return orgerrors.ErrInvitationNotFound
	}
	if current.Status != models.InvitationPending {
		return orgerrors.ErrInvitationAlreadyUsed
	}
	if _, err := s.inviteRepo.UpdateInvitation(ctx, invitationID, data); err != nil {
		return fmt.Errorf("orgsvc: update invitation status: %w", err)
	}
	return nil
}

func (s *OrgService) RejectInvitation(ctx context.Context, invitationID string, requestingUserID string) error {
	// Step 1: Fetch invitation
	inv, err := s.inviteRepo.GetInvitationByID(ctx, invitationID)
	if err != nil || inv == nil {
		return orgerrors.ErrInvitationNotFound
	}

	// Step 1b: only a pending, unexpired invitation can be rejected (an accepted, canceled or already
	// rejected one must not be rewritten)
	if inv.Status != models.InvitationPending {
		return orgerrors.ErrInvitationAlreadyUsed
	}
	if time.Now().After(inv.ExpiresAt) {
		return orgerrors.ErrInvitationExpired
	}

	// Step 2: Fetch the requesting user: only the invited address may reject (the HTTP handler checks this
	// too; Go callers of the service get the same rule)
	var user *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		user, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	if user == nil {
		return autherr.ErrUserNotFound
	}
	if user.Email == "" || !strings.EqualFold(user.Email, inv.Email) {
		return autherr.ErrForbidden
	}

	// Step 3: Require email verification on invitation if enabled in config
	if s.Config.RequireEmailVerificationOnInvitation && !user.EmailVerified {
		return orgerrors.ErrEmailVerificationRequired
	}

	// Step 4: Fetch organization for hook context
	org, _ := s.orgRepo.GetOrgByID(ctx, inv.OrganizationID)

	// Step 5: Execute beforeRejectInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeRejectInvitation != nil {
		if err := s.Config.OrganizationHooks.BeforeRejectInvitation(ctx, orgconfig.BeforeRejectInvitationData{
			Invitation:   inv,
			User:         user,
			Organization: org,
		}); err != nil {
			return err
		}
	}

	// Step 6: Update invitation status to rejected (atomically: only while it is still pending)
	if err := s.transitionPending(ctx, invitationID, map[string]interface{}{"Status": string(models.InvitationRejected)}); err != nil {
		return err
	}

	// Step 7: Execute afterRejectInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterRejectInvitation != nil {
		_ = s.Config.OrganizationHooks.AfterRejectInvitation(ctx, orgconfig.AfterRejectInvitationData{
			Invitation:   inv,
			User:         user,
			Organization: org,
		})
	}

	return nil
}

func (s *OrgService) CancelInvitation(ctx context.Context, invitationID string, requestingUserID string) error {
	// Step 1: Fetch invitation
	inv, err := s.inviteRepo.GetInvitationByID(ctx, invitationID)
	if err != nil || inv == nil {
		return orgerrors.ErrInvitationNotFound
	}
	// Step 1b: only a pending invitation can be canceled (an accepted one must not be rewritten)
	if inv.Status != models.InvitationPending {
		return orgerrors.ErrInvitationAlreadyUsed
	}

	// Step 2: Fetch cancelling user and organization details
	var user *coremodels.User
	if s.userRepo != nil && requestingUserID != "" {
		user, _ = s.userRepo.FindUserByID(ctx, requestingUserID)
	}
	org, _ := s.orgRepo.GetOrgByID(ctx, inv.OrganizationID)

	// Step 3: Execute beforeCancelInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.BeforeCancelInvitation != nil {
		if err := s.Config.OrganizationHooks.BeforeCancelInvitation(ctx, orgconfig.BeforeCancelInvitationData{
			Invitation:   inv,
			CancelledBy:  user,
			Organization: org,
		}); err != nil {
			return err
		}
	}

	// Step 4: Update invitation status to canceled (atomically: only while it is still pending)
	if err := s.transitionPending(ctx, invitationID, map[string]interface{}{"Status": string(models.InvitationCanceled)}); err != nil {
		return err
	}

	// Step 5: Execute afterCancelInvitation lifecycle hook if configured
	if s.Config.OrganizationHooks.AfterCancelInvitation != nil {
		_ = s.Config.OrganizationHooks.AfterCancelInvitation(ctx, orgconfig.AfterCancelInvitationData{
			Invitation:   inv,
			CancelledBy:  user,
			Organization: org,
		})
	}

	return nil
}

func (s *OrgService) ListInvitations(ctx context.Context, orgID string, pagi models.Pagination) ([]models.Invitation, int64, error) {
	return s.inviteRepo.ListInvitationsByOrgID(ctx, orgID, pagi)
}

// ListUserInvitations returns all pending, unexpired invitations addressed to email (with Organization & Inviter preloaded).
func (s *OrgService) ListUserInvitations(ctx context.Context, email string) ([]models.Invitation, error) {
	return s.inviteRepo.ListInvitationsByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
}
