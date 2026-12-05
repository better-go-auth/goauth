package security

import (
	"context"
	"testing"

	coremodels "github.com/better-go-auth/goauth/src/models"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	orgsvc "github.com/better-go-auth/goauth/src/plugins/org/services"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// TestRoleRename_UpdatesPendingInvitations: a role rename also moves the pending invitations carrying the old
// name (single and comma-separated roles), so accepting one afterwards still works; invitations that are no
// longer pending keep their history untouched.
func TestRoleRename_UpdatesPendingInvitations(t *testing.T) {
	cfg := orgconfig.OrgConfig{GoAuth: orgconfig.OrgGoAuth{LegacyPermissions: true},
		DynamicAccessControl: &orgconfig.DynamicAccessControlConfig{Enabled: true}}
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg})
	ctx := context.Background()
	f := env.CreateOrgWithRoles(t, "rename-inv")
	svc := env.OrgPlugin.Service()
	if _, err := svc.CreateRole(ctx, f.ID, "editor", orgmodels.Permission{"project": {"read"}}, f.Owner.ID); err != nil {
		t.Fatal(err)
	}

	// Step 1: invitations with the role alone, in a list, with an unrelated role, and one already canceled
	invite := func(role string) (*helpers.TestUser, string) {
		t.Helper()
		invitee := env.SignUp(t, helpers.UniqueEmail("rename-inv"))
		r := f.Owner.Post(t, "/organization/invite-member", map[string]any{"organizationId": f.ID, "email": invitee.Email, "role": role})
		mustOK(t, r)
		var inv struct {
			ID string `json:"id"`
		}
		r.JSON(t, &inv)
		return invitee, inv.ID
	}
	single, singleID := invite("editor")
	list, listID := invite("member,editor")
	_, otherID := invite("member")
	_, canceledID := invite("editor")
	mustOK(t, f.Owner.Post(t, "/organization/cancel-invitation", map[string]any{"invitationId": canceledID}))

	// Step 2: rename the role
	if _, err := svc.UpdateRoleBy(ctx, f.ID, "editor", "", orgsvc.UpdateRoleData{RoleName: "writer"}, f.Owner.ID); err != nil {
		t.Fatal(err)
	}
	invRole := func(id string) string {
		t.Helper()
		var inv orgmodels.Invitation
		if err := env.DB.Where(&orgmodels.Invitation{Base: coremodels.Base{ID: id}}, "ID").Take(&inv).Error; err != nil {
			t.Fatal(err)
		}
		return string(inv.Role)
	}
	for id, want := range map[string]string{singleID: "writer", listID: "member,writer", otherID: "member", canceledID: "editor"} {
		if got := invRole(id); got != want {
			t.Errorf("invitation %s role = %q, want %q", id, got, want)
		}
	}

	// Step 3: accepting a renamed invitation gives the member the new role
	mustOK(t, single.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": singleID}))
	mustOK(t, list.Post(t, "/organization/accept-invitation", map[string]any{"invitationId": listID}))
	if got := memberRole(t, env, f.ID, single.ID); got != "writer" {
		t.Errorf("accepted invitation member role = %q, want writer", got)
	}
	if got := memberRole(t, env, f.ID, list.ID); got != "member,writer" {
		t.Errorf("accepted multi-role invitation member role = %q, want member,writer", got)
	}
}
