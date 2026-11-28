package security

// Phase 3 (org authorization) regression tests, items 3.5–3.7:
//   - 3.5 (A HIGH-08.4, N7): concurrent accepts create exactly one member; limits hold under concurrency and
//     fail closed when their count query errors;
//   - 3.6 (N8): CreateTeamMember errors abort the surrounding transaction;
//   - 3.7: delete uses the resolved organization id and removes teams, team members and roles; set-active and
//     leave work with sessions kept only in secondary storage; CacheRoles=false disables the L1 role cache;
//     a role rename moves the members holding it; ActiveOrgChanged fires only after a successful update.

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coremodels "github.com/better-go-auth/goauth/src/models"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	orgdtos "github.com/better-go-auth/goauth/src/plugins/org/dtos"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	orgerrors "github.com/better-go-auth/goauth/src/plugins/org/org-errors"
	orgrepo "github.com/better-go-auth/goauth/src/plugins/org/repository"
	orgsvc "github.com/better-go-auth/goauth/src/plugins/org/services"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"gorm.io/gorm"
)

// ─── Fault injection ─────────────────────────────────────────────────────────

var errInjected = errors.New("injected repository failure")

// orgFaults switches on failures of the wrapped org repositories.
type orgFaults struct {
	memberCount      atomic.Bool // IMemberRepo.ListMembersByOrgID
	invitationCount  atomic.Bool // IInvitationRepo.CountPendingInvitationsByOrgID
	orgList          atomic.Bool // IOrgRepo.ListOrgsByUserID
	teamMemberCreate atomic.Bool // ITeamMemberRepo.CreateTeamMember
}

// wrap returns repos whose methods fail while the matching fault is on. The optional interfaces
// (row locks, conditional updates, cleanups) are passed through.
func (f *orgFaults) wrap(r orgrepo.OrgRepositories) orgrepo.OrgRepositories {
	r.IOrgRepo = &faultyOrgRepo{IOrgRepo: r.IOrgRepo, f: f}
	r.IMemberRepo = &faultyMemberRepo{IMemberRepo: r.IMemberRepo, f: f}
	r.IInvitationRepo = &faultyInvitationRepo{IInvitationRepo: r.IInvitationRepo, f: f}
	r.ITeamMemberRepo = &faultyTeamMemberRepo{ITeamMemberRepo: r.ITeamMemberRepo, f: f}
	return r
}

type faultyOrgRepo struct {
	orgrepo.IOrgRepo
	f *orgFaults
}

func (r *faultyOrgRepo) ListOrgsByUserID(ctx context.Context, userID string) ([]orgmodels.Organization, error) {
	if r.f.orgList.Load() {
		return nil, errInjected
	}
	return r.IOrgRepo.ListOrgsByUserID(ctx, userID)
}
func (r *faultyOrgRepo) LockOrganization(ctx context.Context, id string) error {
	return r.IOrgRepo.(orgrepo.IOrgRowLocker).LockOrganization(ctx, id)
}
func (r *faultyOrgRepo) LockUser(ctx context.Context, id string) error {
	return r.IOrgRepo.(orgrepo.IOrgRowLocker).LockUser(ctx, id)
}

type faultyMemberRepo struct {
	orgrepo.IMemberRepo
	f *orgFaults
}

func (r *faultyMemberRepo) ListMembersByOrgID(ctx context.Context, orgID string, p orgmodels.Pagination) ([]orgmodels.Member, int64, error) {
	if r.f.memberCount.Load() {
		return nil, 0, errInjected
	}
	return r.IMemberRepo.ListMembersByOrgID(ctx, orgID, p)
}

type faultyInvitationRepo struct {
	orgrepo.IInvitationRepo
	f *orgFaults
}

func (r *faultyInvitationRepo) CountPendingInvitationsByOrgID(ctx context.Context, orgID string) (int64, error) {
	if r.f.invitationCount.Load() {
		return 0, errInjected
	}
	return r.IInvitationRepo.CountPendingInvitationsByOrgID(ctx, orgID)
}
func (r *faultyInvitationRepo) UpdateInvitationIfStatus(ctx context.Context, id string, from orgmodels.InvitationStatus, data map[string]interface{}) (bool, error) {
	return r.IInvitationRepo.(orgrepo.IInvitationStatusUpdater).UpdateInvitationIfStatus(ctx, id, from, data)
}

type faultyTeamMemberRepo struct {
	orgrepo.ITeamMemberRepo
	f *orgFaults
}

func (r *faultyTeamMemberRepo) CreateTeamMember(ctx context.Context, m *orgmodels.TeamMember) (*orgmodels.TeamMember, error) {
	if r.f.teamMemberCreate.Load() {
		return nil, errInjected
	}
	return r.ITeamMemberRepo.CreateTeamMember(ctx, m)
}
func (r *faultyTeamMemberRepo) DeleteTeamMembersByOrgAndUser(ctx context.Context, orgID, userID string) error {
	return r.ITeamMemberRepo.(orgrepo.IOrgTeamMembersCleaner).DeleteTeamMembersByOrgAndUser(ctx, orgID, userID)
}

// ─── Concurrency barrier ─────────────────────────────────────────────────────

// acceptBarrier holds every BeforeAcceptInvitation call until n callers arrived (or a timeout), so the
// pre-transaction checks of n concurrent accepts all run before any of them inserts.
type acceptBarrier struct {
	armed   atomic.Pointer[barrier]
	timeout time.Duration
}

type barrier struct {
	wg   sync.WaitGroup
	done chan struct{}
}

func (b *acceptBarrier) arm(n int) {
	nb := &barrier{done: make(chan struct{})}
	nb.wg.Add(n)
	go func() { nb.wg.Wait(); close(nb.done) }()
	b.armed.Store(nb)
}

func (b *acceptBarrier) hook(context.Context, orgconfig.BeforeAcceptInvitationData) error {
	nb := b.armed.Load()
	if nb == nil {
		return nil
	}
	nb.wg.Done()
	select {
	case <-nb.done:
	case <-time.After(b.timeout):
	}
	return nil
}

// runConcurrently runs fn n times at once and returns the errors.
func runConcurrently(n int, fn func(i int) error) []error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = fn(i)
		}(i)
	}
	wg.Wait()
	return errs
}

func countNil(errs []error) int {
	n := 0
	for _, e := range errs {
		if e == nil {
			n++
		}
	}
	return n
}

// inviteOverHTTP invites email into f's organization as inviter and returns the invitation id.
func inviteOverHTTP(t *testing.T, inviter *helpers.TestUser, orgID, email, role string, extra map[string]any) string {
	t.Helper()
	body := map[string]any{"organizationId": orgID, "email": email, "role": role}
	for k, v := range extra {
		body[k] = v
	}
	r := inviter.Post(t, "/organization/invite-member", body)
	if r.Status != http.StatusOK && r.Status != http.StatusCreated {
		t.Fatalf("invite-member: %d %s", r.Status, r.Body)
	}
	var inv struct {
		ID string `json:"id"`
	}
	r.JSON(t, &inv)
	return inv.ID
}

// ─── 3.5 accept and limit races ──────────────────────────────────────────────

// TestAcceptInvitation_ConcurrentCreatesOneMember is the A HIGH-08.4 regression: the pending check ran
// outside the transaction and the status update was unconditional, so concurrent accepts of one invitation
// all inserted a member row.
func TestAcceptInvitation_ConcurrentCreatesOneMember(t *testing.T) {
	b := &acceptBarrier{timeout: 2 * time.Second}
	cfg := orgconfig.OrgConfig{OrganizationHooks: orgconfig.OrganizationHooks{BeforeAcceptInvitation: b.hook}}
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg})
	f := env.CreateOrgWithRoles(t, "race")
	invitee := env.SignUp(t, helpers.UniqueEmail("racer"))
	invID := inviteOverHTTP(t, f.Owner, f.ID, invitee.Email, "member", nil)

	// Step 1: n accepts pass the pre-transaction checks together
	const n = 8
	b.arm(n)
	errs := runConcurrently(n, func(int) error {
		return env.OrgPlugin.Service().AcceptInvitation(context.Background(), invID, invitee.ID)
	})
	b.armed.Store(nil)

	// Step 2: exactly one wins; the others see the invitation used (or the membership)
	if ok := countNil(errs); ok != 1 {
		t.Fatalf("%d accepts succeeded, want 1 (errors: %v)", ok, errs)
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, orgerrors.ErrInvitationAlreadyUsed) && !errors.Is(err, orgerrors.ErrAlreadyMember) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if c := memberCount(t, env, f.ID, invitee.ID); c != 1 {
		t.Fatalf("%d member rows for the invitee, want 1", c)
	}
}

// TestMemberUniqueIndex rejects a second (organization, user) member row at the database level.
func TestMemberUniqueIndex(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &orgconfig.OrgConfig{}})
	f := env.CreateOrgWithRoles(t, "uniq")
	now := time.Now().UTC()
	dup := &orgmodels.Member{Base: coremodels.Base{ID: coremodels.NewID(), CreatedAt: now, UpdatedAt: now},
		OrganizationID: f.ID, UserID: f.Member.ID, Role: "member"}
	if err := env.DB.Create(dup).Error; err == nil {
		t.Fatal("a duplicate (organizationId, userId) member row was inserted")
	}
}

// TestMembershipLimit_Concurrent is the N7 race regression: the membership count ran before (outside) the
// insert's transaction, so concurrent accepts for the last free seat all got in.
func TestMembershipLimit_Concurrent(t *testing.T) {
	b := &acceptBarrier{timeout: 2 * time.Second}
	limit := 4 // owner, admin and member take three seats; one is left
	cfg := orgconfig.OrgConfig{MembershipLimit: &limit, OrganizationHooks: orgconfig.OrganizationHooks{BeforeAcceptInvitation: b.hook}}
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg})
	f := env.CreateOrgWithRoles(t, "limit")

	// Step 1: three users invited while a seat is free
	const n = 3
	users := make([]*helpers.TestUser, n)
	invIDs := make([]string, n)
	for i := range users {
		users[i] = env.SignUp(t, helpers.UniqueEmail("seat"))
		invIDs[i] = inviteOverHTTP(t, f.Owner, f.ID, users[i].Email, "member", nil)
	}

	// Step 2: they accept at once
	b.arm(n)
	errs := runConcurrently(n, func(i int) error {
		return env.OrgPlugin.Service().AcceptInvitation(context.Background(), invIDs[i], users[i].ID)
	})
	b.armed.Store(nil)

	// Step 3: one gets the seat, the others hit the limit
	if ok := countNil(errs); ok != 1 {
		t.Fatalf("%d accepts succeeded, want 1 (errors: %v)", ok, errs)
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, orgerrors.ErrMembershipLimitReached) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	_, total, err := env.OrgPlugin.Service().ListMembers(context.Background(), f.ID, orgmodels.Pagination{Limit: 100})
	if err != nil || total != int64(limit) {
		t.Fatalf("members = %d (%v), want %d", total, err, limit)
	}
}

// TestOrgLimits_FailClosedOnCountError is the N7 fail-open regression: every limit check was wrapped in
// `if err == nil`, so a failing count query skipped the limit.
func TestOrgLimits_FailClosedOnCountError(t *testing.T) {
	faults := &orgFaults{}
	memberLimit, invLimit, orgLimit := 50, 50, 5
	cfg := orgconfig.OrgConfig{MembershipLimit: &memberLimit, InvitationLimit: &invLimit, OrganizationLimit: &orgLimit}
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg, OrgRepos: faults.wrap})
	f := env.CreateOrgWithRoles(t, "failclosed")
	ctx := context.Background()

	cases := []struct {
		name  string
		fault *atomic.Bool
		run   func(t *testing.T) error
		check func(t *testing.T)
	}{
		{"invite: member count fails", &faults.memberCount, func(t *testing.T) error {
			_, err := env.OrgPlugin.Service().InviteMember(ctx, f.Owner.ID, orgdtos.InviteMemberInput{
				OrganizationID: f.ID, Email: helpers.UniqueEmail("fc"), Role: "member"})
			return err
		}, nil},
		{"invite: invitation count fails", &faults.invitationCount, func(t *testing.T) error {
			_, err := env.OrgPlugin.Service().InviteMember(ctx, f.Owner.ID, orgdtos.InviteMemberInput{
				OrganizationID: f.ID, Email: helpers.UniqueEmail("fc"), Role: "member"})
			return err
		}, nil},
		{"accept: member count fails", &faults.memberCount, func(t *testing.T) error {
			u := env.SignUp(t, helpers.UniqueEmail("fca"))
			faults.memberCount.Store(false)
			invID := inviteOverHTTP(t, f.Owner, f.ID, u.Email, "member", nil)
			faults.memberCount.Store(true)
			err := env.OrgPlugin.Service().AcceptInvitation(ctx, invID, u.ID)
			if memberCount(t, env, f.ID, u.ID) != 0 {
				t.Fatal("joined although the membership count failed")
			}
			return err
		}, nil},
		{"create org: organization count fails", &faults.orgList, func(t *testing.T) error {
			_, err := env.OrgPlugin.Service().CreateOrganization(ctx, f.Owner.ID, orgdtos.CreateOrgInput{Name: "x", Slug: "fc-" + coremodels.NewID()[:8]})
			return err
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.fault.Store(true)
			defer tc.fault.Store(false)
			if err := tc.run(t); !errors.Is(err, errInjected) {
				t.Fatalf("err = %v, want the injected count failure", err)
			}
		})
	}
}

// ─── 3.6 CreateTeamMember errors ─────────────────────────────────────────────

// TestCreateTeamMember_ErrorAborts is the N8 regression: CreateTeamMember errors were dropped inside the
// create-org and accept transactions, so the org / member was committed without its team row.
func TestCreateTeamMember_ErrorAborts(t *testing.T) {
	faults := &orgFaults{}
	cfg := orgconfig.OrgConfig{}
	teamsEnabled(&cfg)
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg, OrgRepos: faults.wrap})
	ctx := context.Background()
	f := env.CreateOrgWithRoles(t, "teamerr")

	t.Run("create organization with default team", func(t *testing.T) {
		faults.teamMemberCreate.Store(true)
		defer faults.teamMemberCreate.Store(false)
		slug := "teamerr-" + coremodels.NewID()[:8]
		_, err := env.OrgPlugin.Service().CreateOrganization(ctx, f.Owner.ID, orgdtos.CreateOrgInput{Name: "x", Slug: slug})
		if !errors.Is(err, errInjected) {
			t.Fatalf("err = %v, want the injected failure", err)
		}
		if org, _ := env.OrgPlugin.Service().GetOrganizationBySlug(ctx, slug); org != nil {
			t.Fatal("organization was committed without the creator's team row")
		}
	})
	t.Run("accept invitation with team", func(t *testing.T) {
		u := env.SignUp(t, helpers.UniqueEmail("teamerr"))
		invID := inviteOverHTTP(t, f.Owner, f.ID, u.Email, "member", map[string]any{"teamId": defaultTeamID(t, env, f.ID)})
		faults.teamMemberCreate.Store(true)
		defer faults.teamMemberCreate.Store(false)
		if err := env.OrgPlugin.Service().AcceptInvitation(ctx, invID, u.ID); !errors.Is(err, errInjected) {
			t.Fatalf("err = %v, want the injected failure", err)
		}
		if memberCount(t, env, f.ID, u.ID) != 0 {
			t.Fatal("member was committed without its team row")
		}
		if inv, _ := env.OrgPlugin.Service().GetInvitation(ctx, invID); inv == nil || inv.Status != orgmodels.InvitationPending {
			t.Fatal("invitation left accepted after the rollback")
		}
	})
}

// ─── 3.7 org functional bugs ─────────────────────────────────────────────────

// TestDeleteOrg_ResolvedIDAndCascade: the handler passed the raw body id (empty when the active org is
// meant) to the service, and the repository left teams, team members and roles behind.
func TestDeleteOrg_ResolvedIDAndCascade(t *testing.T) {
	cfg := orgconfig.OrgConfig{GoAuth: orgconfig.OrgGoAuth{LegacyPermissions: true},
		DynamicAccessControl: &orgconfig.DynamicAccessControlConfig{Enabled: true}}
	teamsEnabled(&cfg)
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg})
	ctx := context.Background()

	f := env.CreateOrgWithRoles(t, "delorg")
	teamID := defaultTeamID(t, env, f.ID)
	if r := f.Owner.Post(t, "/organization/add-team-member", map[string]any{"teamId": teamID, "userId": f.Member.ID}); r.Status != http.StatusOK && r.Status != http.StatusCreated {
		t.Fatalf("add-team-member: %d %s", r.Status, r.Body)
	}
	if _, err := env.OrgPlugin.Service().CreateRole(ctx, f.ID, "editor", orgmodels.Permission{"project": {"read"}}, f.Owner.ID); err != nil {
		t.Fatal(err)
	}
	// Step 1: the owner's active organization is f (create sets it); delete without an explicit id
	if r := f.Owner.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}); r.Status != http.StatusOK {
		t.Fatalf("set-active: %d %s", r.Status, r.Body)
	}
	if r := f.Owner.Post(t, "/organization/delete", map[string]any{"organizationId": ""}); r.Status != http.StatusOK {
		t.Fatalf("delete active organization: %d %s", r.Status, r.Body)
	}
	// Step 2: nothing of the organization is left
	count := func(q *gorm.DB) int64 {
		var n int64
		if err := q.Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	counts := map[string]int64{
		"organization":     count(env.DB.Model(&orgmodels.Organization{}).Where(&orgmodels.Organization{Base: coremodels.Base{ID: f.ID}}, "ID")),
		"team":             count(env.DB.Model(&orgmodels.Team{}).Where(&orgmodels.Team{OrganizationID: f.ID}, "OrganizationID")),
		"teamMember":       count(env.DB.Model(&orgmodels.TeamMember{}).Where(&orgmodels.TeamMember{TeamID: teamID}, "TeamID")),
		"organizationRole": count(env.DB.Model(&orgmodels.OrganizationRole{}).Where(&orgmodels.OrganizationRole{OrganizationID: f.ID}, "OrganizationID")),
		"member":           count(env.DB.Model(&orgmodels.Member{}).Where(&orgmodels.Member{OrganizationID: f.ID}, "OrganizationID")),
	}
	for table, n := range counts {
		if n != 0 {
			t.Errorf("%d %s rows left after delete", n, table)
		}
	}
}

// TestSetActiveAndLeave_EveryStorageLayout is the 3.7 token-vs-id regression: set-active, create and leave
// looked the session up by id, which finds nothing when sessions live only in secondary storage.
func TestSetActiveAndLeave_EveryStorageLayout(t *testing.T) {
	helpers.RunForEachSessionStorage(t, helpers.SecurityEnvOptions{Org: &orgconfig.OrgConfig{}}, func(t *testing.T, env *helpers.SecurityEnv) {
		f := env.CreateOrgWithRoles(t, "active")
		activeOrg := func(u *helpers.TestUser) string {
			var s struct {
				Session struct {
					ActiveOrganizationID *string `json:"activeOrganizationId"`
				} `json:"session"`
			}
			r := u.Get(t, "/get-session")
			if r.Status != http.StatusOK {
				t.Fatalf("get-session: %d %s", r.Status, r.Body)
			}
			r.JSON(t, &s)
			if s.Session.ActiveOrganizationID == nil {
				return ""
			}
			return *s.Session.ActiveOrganizationID
		}
		// Step 1: create made the organization active for its owner
		if got := activeOrg(f.Owner); got != f.ID {
			t.Fatalf("owner's active organization after create = %q, want %q", got, f.ID)
		}
		// Step 2: set-active for the member
		if r := f.Member.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}); r.Status != http.StatusOK {
			t.Fatalf("set-active: %d %s", r.Status, r.Body)
		}
		if got := activeOrg(f.Member); got != f.ID {
			t.Fatalf("member's active organization = %q, want %q", got, f.ID)
		}
		// Step 3: leaving clears it
		if r := f.Member.Post(t, "/organization/leave", map[string]any{"organizationId": f.ID}); r.Status != http.StatusOK {
			t.Fatalf("leave: %d %s", r.Status, r.Body)
		}
		if got := activeOrg(f.Member); got != "" {
			t.Fatalf("active organization after leave = %q, want none", got)
		}
	})
}

// TestRoleCache_L1DisabledWhenCacheRolesFalse: getOrgRolesCached read and wrote the in-process L1 cache
// even with CacheRoles=false, so role changes made elsewhere (another instance, SQL) were ignored.
func TestRoleCache_L1DisabledWhenCacheRolesFalse(t *testing.T) {
	off := false
	cfg := orgconfig.OrgConfig{GoAuth: orgconfig.OrgGoAuth{LegacyPermissions: true},
		DynamicAccessControl: &orgconfig.DynamicAccessControlConfig{Enabled: true, CacheRoles: &off, L1CacheTTL: time.Hour}}
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg})
	ctx := context.Background()
	f := env.CreateOrgWithRoles(t, "cache")
	svc := env.OrgPlugin.Service()

	if _, err := svc.CreateRole(ctx, f.ID, "editor", orgmodels.Permission{"project": {"read"}}, f.Owner.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.HasPermission(ctx, f.ID, "editor", "project", "read"); err != nil || !ok {
		t.Fatalf("editor project:read = %v %v", ok, err)
	}
	// another instance (or an operator) grants project:write directly in the database
	if err := env.DB.Model(&orgmodels.OrganizationRole{}).
		Where(&orgmodels.OrganizationRole{OrganizationID: f.ID, Role: "editor"}, "OrganizationID", "Role").
		Update("Permission", orgmodels.Permission{"project": {"read", "write"}}).Error; err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.HasPermission(ctx, f.ID, "editor", "project", "write"); err != nil || !ok {
		t.Fatalf("with CacheRoles=false the DB change must be visible at once: project:write = %v %v", ok, err)
	}
}

// TestRoleRename_UpdatesMembers: update-role with data.roleName renamed the role row only, leaving
// members on a name that no longer exists (and losing its permissions).
func TestRoleRename_UpdatesMembers(t *testing.T) {
	cfg := orgconfig.OrgConfig{GoAuth: orgconfig.OrgGoAuth{LegacyPermissions: true},
		DynamicAccessControl: &orgconfig.DynamicAccessControlConfig{Enabled: true}}
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &cfg})
	ctx := context.Background()
	f := env.CreateOrgWithRoles(t, "rename")
	svc := env.OrgPlugin.Service()

	if _, err := svc.CreateRole(ctx, f.ID, "editor", orgmodels.Permission{"project": {"read"}}, f.Owner.ID); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user *helpers.TestUser
		role string
	}{{f.Member, "member,editor"}, {f.Admin, "editor"}} {
		if _, err := svc.UpdateMemberRole(ctx, orgdtos.UpdateMemberRoleInput{OrganizationID: f.ID, MemberID: f.MemberIDs[tc.user.ID], Role: orgmodels.OrgMemberRole(tc.role)}, f.Owner.ID); err != nil {
			t.Fatalf("assign %s: %v", tc.role, err)
		}
	}
	if _, err := svc.UpdateRoleBy(ctx, f.ID, "editor", "", orgsvc.UpdateRoleData{RoleName: "writer"}, f.Owner.ID); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[*helpers.TestUser]string{f.Member: "member,writer", f.Admin: "writer", f.Owner: "owner"} {
		if got := memberRole(t, env, f.ID, user.ID); got != want {
			t.Errorf("%s role = %q, want %q", user.Email, got, want)
		}
	}
	if ok, err := svc.HasPermission(ctx, f.ID, memberRole(t, env, f.ID, f.Member.ID), "project", "read"); err != nil || !ok {
		t.Fatalf("renamed role lost its permission: %v %v", ok, err)
	}
}

// TestActiveOrgChanged_OnlyAfterSuccess is the N14 regression: TriggerActiveOrgChanged fired before the
// session update was checked, so a failed set-active still announced the change (the org service was not
// even wired to the hook registry, so the hook never fired for a successful one).
func TestActiveOrgChanged_OnlyAfterSuccess(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Org: &orgconfig.OrgConfig{}})
	var fired atomic.Int32
	env.Auth.Hooks().OnActiveOrgChanged(func(context.Context, string, string) error {
		fired.Add(1)
		return nil
	})
	f := env.CreateOrgWithRoles(t, "hook")
	fired.Store(0)

	// Step 1: a successful set-active fires once
	if r := f.Member.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}); r.Status != http.StatusOK {
		t.Fatalf("set-active: %d %s", r.Status, r.Body)
	}
	if n := fired.Load(); n != 1 {
		t.Fatalf("ActiveOrgChanged fired %d times after a successful set-active, want 1", n)
	}
	// Step 2: a failed update (unknown session) does not fire
	if _, err := env.OrgPlugin.Service().SetActiveOrganization(context.Background(), "no-such-session", &f.ID, f.Member.ID, ""); err == nil {
		t.Fatal("set-active with an unknown session succeeded")
	}
	// Step 3: nor does another user's session
	if _, err := env.OrgPlugin.Service().SetActiveOrganization(context.Background(), f.Owner.Token, &f.ID, f.Member.ID, ""); err == nil {
		t.Fatal("set-active on another user's session succeeded")
	}
	if n := fired.Load(); n != 1 {
		t.Fatalf("ActiveOrgChanged fired %d times, want 1 (failed updates must not fire)", n)
	}
}
