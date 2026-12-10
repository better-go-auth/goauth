package org_test

import (
	"context"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"net/http"
	"testing"

	goauth "github.com/better-go-auth/goauth"
	serv_interfaces "github.com/better-go-auth/goauth/src/app/services/interfaces"
	loc_conf "github.com/better-go-auth/goauth/src/config"
	coremodels "github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/models/enums"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/better-go-auth/goauth/src/plugins/org"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	orgdtos "github.com/better-go-auth/goauth/src/plugins/org/dtos"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage/memory"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// deleteMode is one session storage layout the deletion test runs under.
type deleteMode struct {
	name      string
	store     *loc_conf.Session // nil: database only, no secondary storage
	secondary bool
	rowsInDB  bool // a session row exists in the database
}

// TestDeleteOrganization_ClearsActiveOrganizationOnSessions: there is no session -> organization foreign key,
// so deleting an organization must clear the active organization (and the active team) of the sessions that
// had it active, wherever those sessions live. A session with another organization active is left alone.
func TestDeleteOrganization_ClearsActiveOrganizationOnSessions(t *testing.T) {
	modes := []deleteMode{
		{name: "database", rowsInDB: true},
		{name: "secondary_storage_only", store: &loc_conf.Session{StoreSessionInDatabase: false, StoreSessionInDatabaseSet: true}, secondary: true},
		{name: "secondary_storage_preserve_in_database", store: &loc_conf.Session{StoreSessionInDatabase: true, StoreSessionInDatabaseSet: true, PreserveSessionInDatabase: true}, secondary: true, rowsInDB: true},
		{name: "secondary_storage_cache_over_database", store: &loc_conf.Session{StoreSessionInDatabase: true, StoreSessionInDatabaseSet: true}, secondary: true, rowsInDB: true},
	}
	for _, dbType := range helpers.AllDatabaseTypes {
		for _, m := range modes {
			t.Run(string(dbType)+"/"+m.name, func(t *testing.T) {
				// SQLite, PostgreSQL and MySQL (skipped under -short or without Docker), each on a private database
				testDeleteOrganizationClearsActiveOrganization(t, helpers.OpenIsolatedDB(t, dbType, nil), m)
			})
		}
	}
}

// testDeleteOrganizationClearsActiveOrganization is the body of the test above for one engine and storage mode.
func testDeleteOrganizationClearsActiveOrganization(t *testing.T, db *gorm.DB, m deleteMode) {
	ctx := context.Background()
	orgPlugin, err := org.NewWithGorm(db, orgconfig.OrgConfig{Teams: &orgconfig.TeamsConfig{Enabled: true}})
	require.NoError(t, err)

	opts := goauth.GoAuthOptions{
		Store: gormstore.New(db),
		AuthConfig: loc_conf.AuthConfig{
			BaseURL: "http://localhost:3000",
			Secret:  "secret-key-32-chars-long-for-test!",
		},
		Plugins: []plugin.Plugin{orgPlugin},
	}
	if m.store != nil {
		opts.AuthConfig.Session = *m.store
	}
	if m.secondary {
		opts.SecondaryStorage = sec_storage.New()
	}
	mux := http.NewServeMux()
	api := humago.New(mux, huma.DefaultConfig("Org Delete Test API", "1.0.0"))
	auth, err := goauth.SetupGoAuth(ctx, api, opts)
	require.NoError(t, err)
	svc := orgPlugin.Service()

	// Step 1: an owner with two organizations, a team in the one that gets deleted
	owner := &coremodels.User{UserDto: coremodels.UserDto{FirstName: "O", LastName: "W", Email: "owner@example.com", EmailVerified: true, Role: enums.User}}
	require.NoError(t, db.Create(owner).Error)
	doomed, err := svc.CreateOrganization(ctx, owner.ID, orgdtos.CreateOrgInput{Name: "Doomed", Slug: "doomed", KeepCurrentActiveOrganization: true})
	require.NoError(t, err)
	other, err := svc.CreateOrganization(ctx, owner.ID, orgdtos.CreateOrgInput{Name: "Other", Slug: "other", KeepCurrentActiveOrganization: true})
	require.NoError(t, err)
	team, err := svc.CreateTeam(ctx, orgdtos.CreateTeamInput{OrganizationID: doomed.ID, Name: "T"}, owner.ID)
	require.NoError(t, err)

	_, err = svc.AddTeamMember(ctx, orgdtos.AddTeamMemberInput{TeamID: team.ID, UserID: owner.ID}, owner.ID)
	require.NoError(t, err)

	// Step 2: two sessions of the owner: one in the doomed organization (with its team), one in the other
	newSession := func(orgID string) *string {
		swu, err := auth.Sessions().Create(ctx, owner, serv_interfaces.SessionMeta{}, serv_interfaces.SessionCreateOptions{
			ActiveOrganizationID: &orgID, ActiveOrganizationRole: ptr("owner"),
		})
		require.NoError(t, err)
		return &swu.Session.Token
	}
	doomedTok, otherTok := newSession(doomed.ID), newSession(other.ID)
	_, err = svc.SetActiveTeam(ctx, *doomedTok, &team.ID, owner.ID)
	require.NoError(t, err)
	sw, err := auth.Sessions().Get(ctx, *doomedTok)
	require.NoError(t, err)
	require.NotNil(t, sw.Session.ActiveTeamID)
	require.NotNil(t, sw.Session.ActiveOrganizationID)

	// Step 3: delete the organization
	require.NoError(t, svc.DeleteOrganization(ctx, doomed.ID, owner.ID))

	// Step 4: the session lost the organization, its role and its team; the other one is untouched
	sw, err = auth.Sessions().Get(ctx, *doomedTok)
	require.NoError(t, err)
	require.NotNil(t, sw)
	require.Nil(t, sw.Session.ActiveOrganizationID, "active organization survived the deletion")
	require.Nil(t, sw.Session.ActiveOrganizationRole)
	require.Nil(t, sw.Session.ActiveTeamID, "active team of the deleted organization survived")
	sw, err = auth.Sessions().Get(ctx, *otherTok)
	require.NoError(t, err)
	require.NotNil(t, sw)
	require.NotNil(t, sw.Session.ActiveOrganizationID)
	require.Equal(t, other.ID, *sw.Session.ActiveOrganizationID)

	// Step 5: stored rows (when the database keeps them) no longer point at the deleted organization
	if m.rowsInDB {
		var n int64
		require.NoError(t, db.Model(&coremodels.Session{}).Where(&coremodels.Session{ActiveOrganizationID: &doomed.ID}, "ActiveOrganizationID").Count(&n).Error)
		require.Zero(t, n)
		require.NoError(t, db.Model(&coremodels.Session{}).Where(&coremodels.Session{ActiveTeamID: &team.ID}, "ActiveTeamID").Count(&n).Error)
		require.Zero(t, n)
	}
}
