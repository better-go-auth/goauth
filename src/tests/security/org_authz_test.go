package security

// Phase 3 (org authorization) regression tests, items 3.1–3.4:
//   - 3.1 (N3): the creator-role guard on update-member-role and invite-member, and the role-exists check;
//   - 3.2 (A CRIT-01): the same checks hold for direct Go calls of OrgService.UpdateMemberRole / InviteMember;
//   - 3.3 (N6): multi-role "owner,admin" members and a custom CreatorRole are protected like "owner";
//   - 3.4 (A HIGH-08.1/.2): no cross-tenant team on invitations, team rows go with the membership, and
//     set-active-team requires membership of the team's organization.
// Each table runs in both permission modes (better-auth access control, goauth legacy rules) where the
// behaviour applies to both.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/common/autherr"
	coremodels "github.com/better-go-auth/goauth/src/models"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	orgdtos "github.com/better-go-auth/goauth/src/plugins/org/dtos"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
	compat "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// ─── Shared helpers ──────────────────────────────────────────────────────────

// orgPermissionMode is one of the org plugin's two permission modes.
type orgPermissionMode struct {
	name string
	cfg  func() orgconfig.OrgConfig
}

// orgPermissionModes lists better-auth mode (the default) and goauth's legacy rules.
var orgPermissionModes = []orgPermissionMode{
	{"better-auth", func() orgconfig.OrgConfig { return orgconfig.OrgConfig{} }},
	{"legacy", func() orgconfig.OrgConfig {
		return orgconfig.OrgConfig{GoAuth: orgconfig.OrgGoAuth{LegacyPermissions: true}}
	}},
}

// forEachOrgMode runs fn once per permission mode, each with its own server built from the mode's config
// (mutated by mut).
func forEachOrgMode(t *testing.T, mut func(*orgconfig.OrgConfig), fn func(t *testing.T, env *helpers.SecurityEnv, mode string)) {
	t.Helper()
	for _, m := range orgPermissionModes {
		t.Run(m.name, func(t *testing.T) {
			cfg := m.cfg()
			if mut != nil {
				mut(&cfg)
			}
			fn(t, helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg}), m.name)
		})
	}
}

// wantHTTPError fails unless r has status and its body names code.
func wantHTTPError(t *testing.T, r *compat.Response, status int, code string) {
	t.Helper()
	if r.Status != status || !strings.Contains(string(r.Body), code) {
		t.Fatalf("got %d %s, want %d %s", r.Status, r.Body, status, code)
	}
}

// setMemberRole overwrites a member row's role in the database (e.g. to build a multi-role owner).
func setMemberRole(t *testing.T, env *helpers.SecurityEnv, memberID, role string) {
	t.Helper()
	if err := env.DB.Model(&orgmodels.Member{}).Where(&orgmodels.Member{Base: coremodels.Base{ID: memberID}}, "ID").
		Update("Role", role).Error; err != nil {
		t.Fatal(err)
	}
}

// memberRole returns userID's role in orgID, or "" when the user is not a member.
func memberRole(t *testing.T, env *helpers.SecurityEnv, orgID, userID string) string {
	t.Helper()
	var m orgmodels.Member
	err := env.DB.Where(&orgmodels.Member{OrganizationID: orgID, UserID: userID}, "OrganizationID", "UserID").Take(&m).Error
	if err != nil {
		return ""
	}
	return string(m.Role)
}

// memberCount returns how many member rows (orgID, userID) has.
func memberCount(t *testing.T, env *helpers.SecurityEnv, orgID, userID string) int64 {
	t.Helper()
	var n int64
	if err := env.DB.Model(&orgmodels.Member{}).Where(&orgmodels.Member{OrganizationID: orgID, UserID: userID}, "OrganizationID", "UserID").
		Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// teamRowCount returns how many team-member rows userID has in teamID.
func teamRowCount(t *testing.T, env *helpers.SecurityEnv, teamID, userID string) int64 {
	t.Helper()
	var n int64
	if err := env.DB.Model(&orgmodels.TeamMember{}).Where(&orgmodels.TeamMember{TeamID: teamID, UserID: userID}, "TeamID", "UserID").
		Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// insertInvitation writes a pending invitation directly (as a pre-fix server could have stored it).
func insertInvitation(t *testing.T, env *helpers.SecurityEnv, orgID, inviterID, email, role string, teamID *string) string {
	t.Helper()
	now := time.Now().UTC()
	inv := &orgmodels.Invitation{
		Base:           coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
		OrganizationID: orgID, InviterID: inviterID, Email: strings.ToLower(email),
		Role: orgmodels.OrgMemberRole(role), TeamID: teamID,
		Status: orgmodels.InvitationPending, ExpiresAt: now.Add(time.Hour),
	}
	if err := env.DB.Create(inv).Error; err != nil {
		t.Fatal(err)
	}
	return inv.ID
}

// createOrg creates an organization as u over HTTP and returns its id.
func createOrg(t *testing.T, u *helpers.TestUser, label string) string {
	t.Helper()
	r := u.Post(t, "/organization/create", map[string]any{"name": label, "slug": strings.ToLower(label + "-" + coremodels.NewID()[:8])})
	if r.Status != http.StatusOK && r.Status != http.StatusCreated {
		t.Fatalf("organization/create: %d %s", r.Status, r.Body)
	}
	var org struct {
		ID string `json:"id"`
	}
	r.JSON(t, &org)
	return org.ID
}

// defaultTeamID returns the id of orgID's only (default) team.
func defaultTeamID(t *testing.T, env *helpers.SecurityEnv, orgID string) string {
	t.Helper()
	var team orgmodels.Team
	if err := env.DB.Where(&orgmodels.Team{OrganizationID: orgID}, "OrganizationID").Take(&team).Error; err != nil {
		t.Fatalf("default team of %s: %v", orgID, err)
	}
	return team.ID
}

func teamsEnabled(c *orgconfig.OrgConfig) { c.Teams = &orgconfig.TeamsConfig{Enabled: true} }

// ─── 3.1 / 3.2 update-member-role ────────────────────────────────────────────

// TestUpdateMemberRole_CreatorGuard_HTTP is the N3 regression over HTTP (better-auth mode, where admins hold
// member:update): before the fix an admin could make itself or anyone owner, demote a multi-role owner and
// assign roles that do not exist. (Legacy mode routes update-member-role to owners only.)
func TestUpdateMemberRole_CreatorGuard_HTTP(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &orgconfig.OrgConfig{}})
	cases := []struct {
		name       string
		actor      func(f *helpers.OrgFixture) *helpers.TestUser
		target     func(f *helpers.OrgFixture) *helpers.TestUser
		ownerRole  string // "" keeps "owner"
		role       string
		wantStatus int
		wantCode   string
	}{
		{"admin makes itself owner", adminOf, adminOf, "", "owner", 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER"},
		{"admin makes member owner", adminOf, memberOf, "", "owner", 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER"},
		{"admin makes member admin,owner", adminOf, memberOf, "", "admin,owner", 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER"},
		{"admin demotes owner", adminOf, ownerOf, "", "member", 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER"},
		{"admin demotes multi-role owner", adminOf, ownerOf, "owner,admin", "admin", 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER"},
		{"admin assigns unknown role", adminOf, memberOf, "", "superuser", 400, "ROLE_NOT_FOUND"},
		{"sole owner demotes itself", ownerOf, ownerOf, "", "admin", 400, "YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER"},
		{"admin changes member to admin", adminOf, memberOf, "", "admin", 200, ""},
		{"owner promotes admin to owner", ownerOf, adminOf, "", "owner", 200, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := env.CreateOrgWithRoles(t, "umr")
			if tc.ownerRole != "" {
				setMemberRole(t, env, f.MemberIDs[f.Owner.ID], tc.ownerRole)
			}
			target := tc.target(f)
			before := memberRole(t, env, f.ID, target.ID)
			r := tc.actor(f).Post(t, "/organization/update-member-role", map[string]any{
				"organizationId": f.ID, "memberId": f.MemberIDs[target.ID], "role": tc.role,
			})
			if tc.wantStatus == 200 {
				if r.Status != http.StatusOK || memberRole(t, env, f.ID, target.ID) != tc.role {
					t.Fatalf("got %d %s (role %q), want 200 and role %q", r.Status, r.Body, memberRole(t, env, f.ID, target.ID), tc.role)
				}
				return
			}
			wantHTTPError(t, r, tc.wantStatus, tc.wantCode)
			if got := memberRole(t, env, f.ID, target.ID); got != before {
				t.Fatalf("role changed to %q on a rejected request (was %q)", got, before)
			}
		})
	}
}

func ownerOf(f *helpers.OrgFixture) *helpers.TestUser  { return f.Owner }
func adminOf(f *helpers.OrgFixture) *helpers.TestUser  { return f.Admin }
func memberOf(f *helpers.OrgFixture) *helpers.TestUser { return f.Member }

// TestUpdateMemberRole_ServiceGuard is the A CRIT-01 regression: OrgService.UpdateMemberRole (the public Go
// API) did no authorization at all, so any caller could change any member of any organization.
func TestUpdateMemberRole_ServiceGuard(t *testing.T) {
	forEachOrgMode(t, nil, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		svc := env.OrgPlugin.Service()
		ctx := context.Background()
		cases := []struct {
			name      string
			actor     func(f, other *helpers.OrgFixture) string
			target    func(f *helpers.OrgFixture) string // user id
			orgID     func(f, other *helpers.OrgFixture) string
			role      string
			ownerRole string
			wantErr   error
		}{
			{"member makes itself owner", uid(memberOf), uidOf(memberOf), sameOrg, "owner", "", orgerrors.ErrNotAllowedToUpdateThisMember},
			{"member makes member admin", uid(memberOf), uidOf(memberOf), sameOrg, "admin", "", orgerrors.ErrNotAllowedToUpdateThisMember},
			{"admin makes itself owner", uid(adminOf), uidOf(adminOf), sameOrg, "owner", "", orgerrors.ErrNotAllowedToUpdateThisMember},
			{"admin demotes owner", uid(adminOf), uidOf(ownerOf), sameOrg, "member", "", orgerrors.ErrNotAllowedToUpdateThisMember},
			{"admin demotes owner,member", uid(adminOf), uidOf(ownerOf), sameOrg, "member", "owner,member", orgerrors.ErrNotAllowedToUpdateThisMember},
			{"outsider changes a member", func(_, o *helpers.OrgFixture) string { return o.Owner.ID }, uidOf(memberOf), sameOrg, "admin", "", autherr.ErrForbidden},
			{"owner of another org passes its own org id", func(_, o *helpers.OrgFixture) string { return o.Owner.ID }, uidOf(memberOf),
				func(_, o *helpers.OrgFixture) string { return o.ID }, "admin", "", orgerrors.ErrMemberNotFound},
			{"owner assigns unknown role", uid(ownerOf), uidOf(memberOf), sameOrg, "ghost", "", orgerrors.ErrOrgRoleNotFound},
			{"sole owner demotes itself", uid(ownerOf), uidOf(ownerOf), sameOrg, "admin", "", orgerrors.ErrCannotLeaveWithoutOwner},
			{"sole multi-role owner drops owner", uid(ownerOf), uidOf(ownerOf), sameOrg, "admin", "owner,admin", orgerrors.ErrCannotLeaveWithoutOwner},
			{"owner makes member admin", uid(ownerOf), uidOf(memberOf), sameOrg, "admin", "", nil},
			{"owner promotes admin to owner", uid(ownerOf), uidOf(adminOf), sameOrg, "owner", "", nil},
			{"admin makes member admin,member", uid(adminOf), uidOf(memberOf), sameOrg, "admin,member", "", nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f, other := env.CreateOrgWithRoles(t, "svc"), env.CreateOrgWithRoles(t, "other")
				if tc.ownerRole != "" {
					setMemberRole(t, env, f.MemberIDs[f.Owner.ID], tc.ownerRole)
				}
				targetID := tc.target(f)
				before := memberRole(t, env, f.ID, targetID)
				_, err := svc.UpdateMemberRole(ctx, orgdtos.UpdateMemberRoleInput{
					OrganizationID: tc.orgID(f, other), MemberID: f.MemberIDs[targetID], Role: orgmodels.OrgMemberRole(tc.role),
				}, tc.actor(f, other))
				if tc.wantErr == nil {
					if err != nil || memberRole(t, env, f.ID, targetID) != tc.role {
						t.Fatalf("err %v, role %q, want role %q", err, memberRole(t, env, f.ID, targetID), tc.role)
					}
					return
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if got := memberRole(t, env, f.ID, targetID); got != before {
					t.Fatalf("role changed to %q on a rejected call (was %q)", got, before)
				}
			})
		}
	})
}

func uid(pick func(*helpers.OrgFixture) *helpers.TestUser) func(f, _ *helpers.OrgFixture) string {
	return func(f, _ *helpers.OrgFixture) string { return pick(f).ID }
}

func uidOf(pick func(*helpers.OrgFixture) *helpers.TestUser) func(f *helpers.OrgFixture) string {
	return func(f *helpers.OrgFixture) string { return pick(f).ID }
}

func sameOrg(f, _ *helpers.OrgFixture) string { return f.ID }

// ─── 3.1 invite-member ───────────────────────────────────────────────────────

// TestInviteMember_CreatorRoleGuard is the N3 regression for invitations: an admin could invite a second
// account of its own as owner and accept it; unknown roles were stored as given.
func TestInviteMember_CreatorRoleGuard(t *testing.T) {
	forEachOrgMode(t, nil, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		cases := []struct {
			name       string
			actor      func(f *helpers.OrgFixture) *helpers.TestUser
			role       string
			wantStatus int
			wantCode   string
		}{
			{"admin invites owner", adminOf, "owner", 403, "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE"},
			{"admin invites member,owner", adminOf, "member,owner", 403, "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE"},
			{"owner invites unknown role", ownerOf, "ghost", 400, "ROLE_NOT_FOUND"},
			{"admin invites unknown role", adminOf, "admin,ghost", 400, "ROLE_NOT_FOUND"},
			{"admin invites admin", adminOf, "admin", 201, ""},
			{"owner invites owner", ownerOf, "owner", 201, ""},
		}
		f := env.CreateOrgWithRoles(t, "inv")
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := tc.actor(f).Post(t, "/organization/invite-member", map[string]any{
					"organizationId": f.ID, "email": helpers.UniqueEmail("invitee"), "role": tc.role,
				})
				if tc.wantStatus == 201 {
					if r.Status != http.StatusOK && r.Status != http.StatusCreated {
						t.Fatalf("got %d %s, want success", r.Status, r.Body)
					}
					return
				}
				wantHTTPError(t, r, tc.wantStatus, tc.wantCode)
			})
		}

		// direct Go callers: a plain member may not invite at all, an admin not as owner
		t.Run("service: member invites", func(t *testing.T) {
			_, err := env.OrgPlugin.Service().InviteMember(context.Background(), f.Member.ID, orgdtos.InviteMemberInput{
				OrganizationID: f.ID, Email: helpers.UniqueEmail("svc"), Role: "admin"})
			if !errors.Is(err, orgerrors.ErrNotAllowedToInviteUsers) {
				t.Fatalf("err = %v, want %v", err, orgerrors.ErrNotAllowedToInviteUsers)
			}
		})
		t.Run("service: outsider invites", func(t *testing.T) {
			outsider := env.SignUp(t, helpers.UniqueEmail("outsider"))
			_, err := env.OrgPlugin.Service().InviteMember(context.Background(), outsider.ID, orgdtos.InviteMemberInput{
				OrganizationID: f.ID, Email: helpers.UniqueEmail("svc"), Role: "member"})
			if !errors.Is(err, orgerrors.ErrNotAMemberOfThisOrganization) {
				t.Fatalf("err = %v, want %v", err, orgerrors.ErrNotAMemberOfThisOrganization)
			}
		})
		t.Run("service: admin invites owner", func(t *testing.T) {
			_, err := env.OrgPlugin.Service().InviteMember(context.Background(), f.Admin.ID, orgdtos.InviteMemberInput{
				OrganizationID: f.ID, Email: helpers.UniqueEmail("svc"), Role: "owner"})
			if !errors.Is(err, orgerrors.ErrNotAllowedToInviteWithRole) {
				t.Fatalf("err = %v, want %v", err, orgerrors.ErrNotAllowedToInviteWithRole)
			}
		})

		// an owner invitation an admin created before the fix is not honoured on accept
		t.Run("stored admin-made owner invitation is refused on accept", func(t *testing.T) {
			alt := env.SignUp(t, helpers.UniqueEmail("alt"))
			invID := insertInvitation(t, env, f.ID, f.Admin.ID, alt.Email, "owner", nil)
			r := alt.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": invID})
			wantHTTPError(t, r, 403, "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE")
			if role := memberRole(t, env, f.ID, alt.ID); role != "" {
				t.Fatalf("alt account joined as %q", role)
			}
		})
	})
}

// ─── 3.3 multi-role and custom creator role ─────────────────────────────────

// TestMultiRoleOwner_Protections is the N6 regression: owner checks compared Role == "owner", so an
// "owner,admin" member could be removed by an admin and a sole "owner,member" could leave the organization.
func TestMultiRoleOwner_Protections(t *testing.T) {
	forEachOrgMode(t, nil, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		for _, ownerRole := range []string{"owner,admin", "member,owner"} {
			t.Run(ownerRole, func(t *testing.T) {
				t.Run("admin cannot remove", func(t *testing.T) {
					f := env.CreateOrgWithRoles(t, "mr")
					setMemberRole(t, env, f.MemberIDs[f.Owner.ID], ownerRole)
					r := f.Admin.Post(t, "/organization/remove-member", map[string]any{"organizationId": f.ID, "memberIdOrEmail": f.Owner.Email})
					wantHTTPError(t, r, 400, "CANNOT_REMOVE_OWNER")
					if memberCount(t, env, f.ID, f.Owner.ID) != 1 {
						t.Fatal("owner was removed")
					}
				})
				t.Run("admin cannot demote via the Go API", func(t *testing.T) {
					f := env.CreateOrgWithRoles(t, "mr")
					setMemberRole(t, env, f.MemberIDs[f.Owner.ID], ownerRole)
					_, err := env.OrgPlugin.Service().UpdateMemberRole(context.Background(), orgdtos.UpdateMemberRoleInput{
						OrganizationID: f.ID, MemberID: f.MemberIDs[f.Owner.ID], Role: "member"}, f.Admin.ID)
					if !errors.Is(err, orgerrors.ErrNotAllowedToUpdateThisMember) {
						t.Fatalf("err = %v", err)
					}
				})
				t.Run("sole owner cannot leave", func(t *testing.T) {
					f := env.CreateOrgWithRoles(t, "mr")
					setMemberRole(t, env, f.MemberIDs[f.Owner.ID], ownerRole)
					r := f.Owner.Post(t, "/organization/leave", map[string]any{"organizationId": f.ID})
					wantHTTPError(t, r, 400, "CANNOT_LEAVE_AS_SOLE_OWNER")
					if memberCount(t, env, f.ID, f.Owner.ID) != 1 {
						t.Fatal("sole owner left the organization")
					}
				})
				t.Run("owner may leave when another owner remains", func(t *testing.T) {
					f := env.CreateOrgWithRoles(t, "mr")
					setMemberRole(t, env, f.MemberIDs[f.Owner.ID], ownerRole)
					setMemberRole(t, env, f.MemberIDs[f.Admin.ID], "admin,owner")
					if r := f.Owner.Post(t, "/organization/leave", map[string]any{"organizationId": f.ID}); r.Status != http.StatusOK {
						t.Fatalf("leave: %d %s", r.Status, r.Body)
					}
				})
			})
		}
	})
}

// TestCustomCreatorRole_Protections: with CreatorRole "founder" the creator is protected like an owner
// (before the fix only the literal "owner" was: an admin could remove the founder, the sole founder could
// leave, and an admin could invite more founders).
func TestCustomCreatorRole_Protections(t *testing.T) {
	roles := orgconfig.DefaultRoles()
	roles["founder"] = orgconfig.OwnerAC
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &orgconfig.OrgConfig{CreatorRole: "founder", AccessRoles: roles}})

	f := env.CreateOrgWithRoles(t, "founder")
	if got := memberRole(t, env, f.ID, f.Owner.ID); got != "founder" {
		t.Fatalf("creator role = %q, want founder", got)
	}
	t.Run("admin cannot invite a founder", func(t *testing.T) {
		r := f.Admin.Post(t, "/organization/invite-member", map[string]any{"organizationId": f.ID, "email": helpers.UniqueEmail("x"), "role": "founder"})
		wantHTTPError(t, r, 403, "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE")
	})
	t.Run("admin cannot make itself founder", func(t *testing.T) {
		r := f.Admin.Post(t, "/organization/update-member-role", map[string]any{"organizationId": f.ID, "memberId": f.MemberIDs[f.Admin.ID], "role": "founder"})
		wantHTTPError(t, r, 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER")
	})
	t.Run("admin cannot remove the founder", func(t *testing.T) {
		r := f.Admin.Post(t, "/organization/remove-member", map[string]any{"organizationId": f.ID, "memberIdOrEmail": f.Owner.Email})
		wantHTTPError(t, r, 400, "CANNOT_REMOVE_OWNER")
	})
	t.Run("sole founder cannot leave", func(t *testing.T) {
		r := f.Owner.Post(t, "/organization/leave", map[string]any{"organizationId": f.ID})
		wantHTTPError(t, r, 400, "CANNOT_LEAVE_AS_SOLE_OWNER")
	})
	t.Run("founder invites a founder", func(t *testing.T) {
		r := f.Owner.Post(t, "/organization/invite-member", map[string]any{"organizationId": f.ID, "email": helpers.UniqueEmail("y"), "role": "founder"})
		if r.Status != http.StatusOK && r.Status != http.StatusCreated {
			t.Fatalf("got %d %s", r.Status, r.Body)
		}
	})
}

// ─── 3.4 teams ───────────────────────────────────────────────────────────────

// TestInviteMember_CrossTenantTeam is the A HIGH-08.1 regression: an owner of org A could invite into a team
// of org B, and accepting inserted a team row across tenants.
func TestInviteMember_CrossTenantTeam(t *testing.T) {
	forEachOrgMode(t, teamsEnabled, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		victim := env.CreateOrgWithRoles(t, "victim")
		victimTeam := defaultTeamID(t, env, victim.ID)
		attacker := env.SignUp(t, helpers.UniqueEmail("attacker"))
		attackerOrg := createOrg(t, attacker, "attacker")
		alt := env.SignUp(t, helpers.UniqueEmail("alt"))

		// Step 1: the invitation is refused
		r := attacker.Post(t, "/organization/invite-member", map[string]any{
			"organizationId": attackerOrg, "email": alt.Email, "role": "member", "teamId": victimTeam})
		wantHTTPError(t, r, 404, "TEAM_NOT_FOUND")

		// Step 2: a cross-tenant invitation stored before the fix does not add a team row on accept
		invID := insertInvitation(t, env, attackerOrg, attacker.ID, alt.Email, "member", &victimTeam)
		if r := alt.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": invID}); r.Status != http.StatusOK {
			t.Fatalf("accept: %d %s", r.Status, r.Body)
		}
		if n := teamRowCount(t, env, victimTeam, alt.ID); n != 0 {
			t.Fatalf("alt account was added to the victim's team (%d rows)", n)
		}
		// a team of the inviting organization still works
		ownTeam := defaultTeamID(t, env, attackerOrg)
		other := env.SignUp(t, helpers.UniqueEmail("other"))
		r = attacker.Post(t, "/organization/invite-member", map[string]any{
			"organizationId": attackerOrg, "email": other.Email, "role": "member", "teamId": ownTeam})
		if r.Status != http.StatusOK && r.Status != http.StatusCreated {
			t.Fatalf("own-team invite: %d %s", r.Status, r.Body)
		}
	})
}

// TestTeamRows_RemovedWithMembership is the A HIGH-08.2 regression: remove-member and leave kept the
// user's team rows, so a removed user kept team access.
func TestTeamRows_RemovedWithMembership(t *testing.T) {
	forEachOrgMode(t, teamsEnabled, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		f := env.CreateOrgWithRoles(t, "teams")
		teamID := defaultTeamID(t, env, f.ID)
		for _, u := range []*helpers.TestUser{f.Admin, f.Member} {
			if r := f.Owner.Post(t, "/organization/add-team-member", map[string]any{"teamId": teamID, "userId": u.ID}); r.Status != http.StatusOK && r.Status != http.StatusCreated {
				t.Fatalf("add-team-member: %d %s", r.Status, r.Body)
			}
		}
		// Step 1: removed by the owner
		if r := f.Owner.Post(t, "/organization/remove-member", map[string]any{"organizationId": f.ID, "memberIdOrEmail": f.Member.Email}); r.Status != http.StatusOK {
			t.Fatalf("remove-member: %d %s", r.Status, r.Body)
		}
		if n := teamRowCount(t, env, teamID, f.Member.ID); n != 0 {
			t.Fatalf("removed member keeps %d team rows", n)
		}
		// Step 2: leaving
		if r := f.Admin.Post(t, "/organization/leave", map[string]any{"organizationId": f.ID}); r.Status != http.StatusOK {
			t.Fatalf("leave: %d %s", r.Status, r.Body)
		}
		if n := teamRowCount(t, env, teamID, f.Admin.ID); n != 0 {
			t.Fatalf("leaving admin keeps %d team rows", n)
		}
		// the owner's own team row is untouched
		if n := teamRowCount(t, env, teamID, f.Owner.ID); n != 1 {
			t.Fatalf("owner team rows = %d, want 1", n)
		}
	})
}

// TestSetActiveTeam_RequiresOrgMembership is the A HIGH-08.2 regression: set-active-team only checked the
// team row, so a user removed from the organization (with a left-over team row) could still activate it.
func TestSetActiveTeam_RequiresOrgMembership(t *testing.T) {
	forEachOrgMode(t, teamsEnabled, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		f := env.CreateOrgWithRoles(t, "activeteam")
		teamID := defaultTeamID(t, env, f.ID)
		if r := f.Owner.Post(t, "/organization/add-team-member", map[string]any{"teamId": teamID, "userId": f.Member.ID}); r.Status != http.StatusOK && r.Status != http.StatusCreated {
			t.Fatalf("add-team-member: %d %s", r.Status, r.Body)
		}
		// Step 1: a member of the team and the organization may activate it
		if r := f.Member.Post(t, "/organization/set-active-team", map[string]any{"teamId": teamID}); r.Status != http.StatusOK {
			t.Fatalf("set-active-team as member: %d %s", r.Status, r.Body)
		}
		// Step 2: the membership is gone (as a pre-fix remove left it), the team row stays
		if err := env.DB.Where(&orgmodels.Member{OrganizationID: f.ID, UserID: f.Member.ID}, "OrganizationID", "UserID").Delete(&orgmodels.Member{}).Error; err != nil {
			t.Fatal(err)
		}
		r := f.Member.Post(t, "/organization/set-active-team", map[string]any{"teamId": teamID})
		if r.Status != http.StatusForbidden {
			t.Fatalf("set-active-team without org membership: %d %s, want 403", r.Status, r.Body)
		}
	})
}
