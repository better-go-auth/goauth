package security

// Phase 6.7 (leftovers noted out of scope in Phase 3, A HIGH-08.3 / HIGH-08.4):
//   - reject-invitation and cancel-invitation only act on a pending invitation (atomically), and
//     reject-invitation checks the invitee's email and the expiry in the service too;
//   - legacy mode's owner/admin shortcut no longer lets an admin pass owner-only operations
//     (organization:delete) through the Go service API;
//   - set-active-organization drops the active team when the organization changes.

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/common/autherr"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	orgdtos "github.com/better-go-auth/goauth/src/plugins/org/dtos"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
	compat "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// mustOK fails the test unless r is a 200/201.
func mustOK(t *testing.T, r *compat.Response) {
	t.Helper()
	if r.Status != http.StatusOK && r.Status != http.StatusCreated {
		t.Fatalf("unexpected %d %s", r.Status, r.Body)
	}
}

// autherrIs reports whether err is the auth error target (same code).
func autherrIs(err error, target error) bool {
	a, b := autherr.AsAuthError(err), autherr.AsAuthError(target)
	return a != nil && b != nil && a.Code == b.Code
}

// rejectReq has the invitee reject the invitation.
func rejectReq(t *testing.T, invitee *helpers.TestUser, id string) *compat.Response {
	t.Helper()
	return invitee.Post(t, "/organization/reject-invitation", map[string]any{"invitationId": id})
}

// cancelReq returns a request that has the organization owner cancel the invitation.
func cancelReq(f *helpers.OrgFixture) func(t *testing.T, invitee *helpers.TestUser, id string) *compat.Response {
	return func(t *testing.T, _ *helpers.TestUser, id string) *compat.Response {
		t.Helper()
		return f.Owner.Post(t, "/organization/cancel-invitation", map[string]any{"invitationId": id})
	}
}

// invite makes the owner invite a fresh, signed-up user as "member" and returns that user and the invitation id.
func inviteFreshUser(t *testing.T, env *helpers.SecurityEnv, f *helpers.OrgFixture) (*helpers.TestUser, string) {
	t.Helper()
	invitee := env.SignUp(t, helpers.UniqueEmail("p6-invitee"))
	r := f.Owner.Post(t, "/organization/invite-member", map[string]any{"organizationId": f.ID, "email": invitee.Email, "role": "member"})
	if r.Status != http.StatusOK && r.Status != http.StatusCreated {
		t.Fatalf("invite-member: %d %s", r.Status, r.Body)
	}
	var inv struct {
		ID string `json:"id"`
	}
	r.JSON(t, &inv)
	return invitee, inv.ID
}

func invitationStatus(t *testing.T, env *helpers.SecurityEnv, id string) orgmodels.InvitationStatus {
	t.Helper()
	inv, err := env.OrgPlugin.Service().GetInvitation(context.Background(), id)
	if err != nil || inv == nil {
		t.Fatalf("invitation %s: %v", id, err)
	}
	return inv.Status
}

// TestInvitation_RejectAndCancelRequirePending: an accepted, rejected or canceled invitation is not rewritten
// by a later reject or cancel, and an expired invitation cannot be rejected.
func TestInvitation_RejectAndCancelRequirePending(t *testing.T) {
	forEachOrgMode(t, nil, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		f := env.CreateOrgWithRoles(t, "p6inv")
		cases := []struct {
			name string
			// prepare moves the invitation into the starting state
			prepare func(t *testing.T, invitee *helpers.TestUser, id string)
			// act is the request under test
			act        func(t *testing.T, invitee *helpers.TestUser, id string) *compat.Response
			wantStatus int
			wantCode   string
			wantState  orgmodels.InvitationStatus
		}{
			{"reject after accept",
				func(t *testing.T, u *helpers.TestUser, id string) {
					mustOK(t, u.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": id}))
				},
				rejectReq, http.StatusBadRequest, "INVITATION_ALREADY_USED", orgmodels.InvitationAccepted},
			{"reject after reject",
				func(t *testing.T, u *helpers.TestUser, id string) {
					mustOK(t, u.Post(t, "/organization/reject-invitation", map[string]any{"invitationId": id}))
				},
				rejectReq, http.StatusBadRequest, "INVITATION_ALREADY_USED", orgmodels.InvitationRejected},
			{"reject after cancel",
				func(t *testing.T, u *helpers.TestUser, id string) {
					mustOK(t, f.Owner.Post(t, "/organization/cancel-invitation", map[string]any{"invitationId": id}))
				},
				rejectReq, http.StatusBadRequest, "INVITATION_ALREADY_USED", orgmodels.InvitationCanceled},
			{"cancel after accept",
				func(t *testing.T, u *helpers.TestUser, id string) {
					mustOK(t, u.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": id}))
				},
				cancelReq(f), http.StatusBadRequest, "INVITATION_ALREADY_USED", orgmodels.InvitationAccepted},
			{"cancel after reject",
				func(t *testing.T, u *helpers.TestUser, id string) {
					mustOK(t, u.Post(t, "/organization/reject-invitation", map[string]any{"invitationId": id}))
				},
				cancelReq(f), http.StatusBadRequest, "INVITATION_ALREADY_USED", orgmodels.InvitationRejected},
			{"cancel after cancel",
				func(t *testing.T, u *helpers.TestUser, id string) {
					mustOK(t, f.Owner.Post(t, "/organization/cancel-invitation", map[string]any{"invitationId": id}))
				},
				cancelReq(f), http.StatusBadRequest, "INVITATION_ALREADY_USED", orgmodels.InvitationCanceled},
			{"reject expired",
				func(t *testing.T, u *helpers.TestUser, id string) {
					if err := env.DB.Model(&orgmodels.Invitation{}).Where("id = ?", id).Update("expires_at", time.Now().Add(-time.Hour)).Error; err != nil {
						t.Fatal(err)
					}
				},
				rejectReq, http.StatusBadRequest, "INVITATION_EXPIRED", orgmodels.InvitationPending},
			{"reject pending (guard)", func(*testing.T, *helpers.TestUser, string) {},
				rejectReq, http.StatusOK, "", orgmodels.InvitationRejected},
			{"cancel pending (guard)", func(*testing.T, *helpers.TestUser, string) {},
				cancelReq(f), http.StatusOK, "", orgmodels.InvitationCanceled},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				invitee, id := inviteFreshUser(t, env, f)
				tc.prepare(t, invitee, id)
				r := tc.act(t, invitee, id)
				if tc.wantCode == "" {
					if r.Status != tc.wantStatus {
						t.Fatalf("status = %d %s, want %d", r.Status, r.Body, tc.wantStatus)
					}
				} else {
					wantHTTPError(t, r, tc.wantStatus, tc.wantCode)
				}
				if got := invitationStatus(t, env, id); got != tc.wantState {
					t.Fatalf("invitation status = %q, want %q", got, tc.wantState)
				}
			})
		}
	})
}

// TestRejectInvitation_ServiceChecksRecipient: a direct Go call cannot reject somebody else's invitation
// (the HTTP handler checked this, the service did not), and an unknown user is refused.
func TestRejectInvitation_ServiceChecksRecipient(t *testing.T) {
	forEachOrgMode(t, nil, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		f := env.CreateOrgWithRoles(t, "p6rej")
		invitee, id := inviteFreshUser(t, env, f)
		svc := env.OrgPlugin.Service()
		ctx := context.Background()

		if err := svc.RejectInvitation(ctx, id, f.Member.ID); err == nil || !autherrIs(err, autherr.ErrForbidden) {
			t.Fatalf("reject by another user: err = %v, want forbidden", err)
		}
		if err := svc.RejectInvitation(ctx, id, "no-such-user"); err == nil {
			t.Fatal("reject by an unknown user succeeded")
		}
		if err := svc.RejectInvitation(ctx, id, ""); err == nil {
			t.Fatal("reject without a user succeeded")
		}
		if got := invitationStatus(t, env, id); got != orgmodels.InvitationPending {
			t.Fatalf("invitation status = %q after refused rejects, want pending", got)
		}
		if err := svc.RejectInvitation(ctx, id, invitee.ID); err != nil {
			t.Fatalf("reject by the invitee: %v", err)
		}
	})
}

// TestInvitation_ConcurrentRejectAndCancelOneWins: of N concurrent reject / cancel calls on one pending
// invitation exactly one wins and the final status is the winner's. Run with -race.
func TestInvitation_ConcurrentRejectAndCancelOneWins(t *testing.T) {
	forEachOrgMode(t, nil, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		f := env.CreateOrgWithRoles(t, "p6race")
		invitee, id := inviteFreshUser(t, env, f)
		svc := env.OrgPlugin.Service()
		ctx := context.Background()
		var wins, alreadyUsed atomic.Int64
		var rejectWins, cancelWins atomic.Int64
		helpers.RunConcurrently(8, func(i int) {
			var err error
			if i%2 == 0 {
				err = svc.RejectInvitation(ctx, id, invitee.ID)
			} else {
				err = svc.CancelInvitation(ctx, id, f.Owner.ID)
			}
			switch {
			case err == nil:
				wins.Add(1)
				if i%2 == 0 {
					rejectWins.Add(1)
				} else {
					cancelWins.Add(1)
				}
			case autherrIs(err, orgerrors.ErrInvitationAlreadyUsed):
				alreadyUsed.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
		if wins.Load() != 1 || alreadyUsed.Load() != 7 {
			t.Fatalf("wins = %d, already-used = %d, want 1 and 7", wins.Load(), alreadyUsed.Load())
		}
		want := orgmodels.InvitationRejected
		if cancelWins.Load() == 1 {
			want = orgmodels.InvitationCanceled
		}
		if got := invitationStatus(t, env, id); got != want {
			t.Fatalf("final status = %q, want the winner's %q", got, want)
		}
	})
}

// TestDeleteOrganization_ServiceAdminShortcutIsNotOwnerOnly: through the Go service API an admin must not pass
// organization:delete (legacy mode's owner/admin shortcut used to let it), while the owner still can and the
// admin keeps its other powers.
func TestDeleteOrganization_ServiceAdminShortcutIsNotOwnerOnly(t *testing.T) {
	forEachOrgMode(t, nil, func(t *testing.T, env *helpers.SecurityEnv, mode string) {
		f := env.CreateOrgWithRoles(t, "p6del")
		svc := env.OrgPlugin.Service()
		ctx := context.Background()

		// Step 1: the admin cannot delete the organization, nor the member
		for name, uid := range map[string]string{"admin": f.Admin.ID, "member": f.Member.ID} {
			if err := svc.DeleteOrganization(ctx, f.ID, uid); err == nil || !autherrIs(err, autherr.ErrForbidden) {
				t.Fatalf("%s deleting the organization: err = %v, want forbidden", name, err)
			}
		}
		if org, err := svc.GetOrganization(ctx, f.ID); err != nil || org == nil {
			t.Fatalf("organization gone after refused deletes: %v", err)
		}
		// Step 2: the admin still updates it (not owner-only)
		newName := "renamed by admin"
		if _, err := svc.UpdateOrganization(ctx, f.ID, orgdtos.UpdateOrgInput{Name: &newName}, f.Admin.ID); err != nil {
			t.Fatalf("admin update: %v", err)
		}
		// Step 3: the owner deletes it
		if err := svc.DeleteOrganization(ctx, f.ID, f.Owner.ID); err != nil {
			t.Fatalf("owner delete: %v", err)
		}
	})
}

// TestSetActiveOrganization_ClearsActiveTeam: switching organization drops the active team; selecting the
// same organization again keeps it.
func TestSetActiveOrganization_ClearsActiveTeam(t *testing.T) {
	cfg := orgconfig.OrgConfig{}
	teamsEnabled(&cfg)
	helpers.RunForEachSessionStorage(t, helpers.SecurityEnvOptions{Org: &cfg}, func(t *testing.T, env *helpers.SecurityEnv) {
		f := env.CreateOrgWithRoles(t, "p6team")
		teamID := defaultTeamID(t, env, f.ID)
		activeTeam := func() string {
			var out struct {
				Session struct {
					ActiveTeamID *string `json:"activeTeamId"`
				} `json:"session"`
			}
			r := f.Owner.Get(t, "/get-session")
			if r.Status != http.StatusOK {
				t.Fatalf("get-session: %d %s", r.Status, r.Body)
			}
			r.JSON(t, &out)
			if out.Session.ActiveTeamID == nil {
				return ""
			}
			return *out.Session.ActiveTeamID
		}
		// Step 1: the owner has a second organization, and org 1 + its team active
		r := f.Owner.Post(t, "/organization/create", map[string]any{"name": "second", "slug": helpers.UniqueEmail("p6team")[:20]})
		mustOK(t, r)
		var second struct {
			ID string `json:"id"`
		}
		r.JSON(t, &second)
		mustOK(t, f.Owner.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}))
		mustOK(t, f.Owner.Post(t, "/organization/set-active-team", map[string]any{"teamId": teamID}))
		if got := activeTeam(); got != teamID {
			t.Fatalf("active team = %q, want %q", got, teamID)
		}
		// Step 2: selecting the same organization keeps the team
		mustOK(t, f.Owner.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}))
		if got := activeTeam(); got != teamID {
			t.Fatalf("active team after re-selecting the same organization = %q, want it kept", got)
		}
		// Step 3: another organization drops it
		mustOK(t, f.Owner.Post(t, "/organization/set-active", map[string]any{"organizationId": second.ID}))
		if got := activeTeam(); got != "" {
			t.Fatalf("active team after switching organization = %q, want none", got)
		}
		// Step 4: and it stays dropped when going back
		mustOK(t, f.Owner.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}))
		if got := activeTeam(); got != "" {
			t.Fatalf("active team after switching back = %q, want none", got)
		}
	})
}
