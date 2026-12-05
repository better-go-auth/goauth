package org_test

// Limitations fix: the invitation send follows GoAuth.SendEmailAsync (background by default).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/stretchr/testify/require"
)

// inviteOnce creates an org and invites one member through HTTP; it returns the invite response.
func inviteOnce(t *testing.T, cfg orgconfig.OrgConfig, slug string) (status int) {
	t.Helper()
	env, _ := setupTeamsEnv(t, cfg)
	_, ownerAuth := setupOrgHTTPUser(t, env, slug+"-owner@example.com", "", "")
	rec := doOrgHTTP(t, env.Mux, http.MethodPost, "/api/auth/organization/create", map[string]any{"name": slug, "slug": slug}, ownerAuth["Authorization"])
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var org struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &org))
	rec = doOrgHTTP(t, env.Mux, http.MethodPost, "/api/auth/organization/invite-member", map[string]any{
		"organizationId": org.ID, "email": slug + "-guest@example.com", "role": "member",
	}, ownerAuth["Authorization"])
	return rec.Code
}

func TestInvite_AsyncSlowSenderDoesNotDelayRequest(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	begin := time.Now()
	code := inviteOnce(t, orgconfig.OrgConfig{InvitaionConfig: orgconfig.InvitaionConfig{
		SendInvitationEmail: func(ctx context.Context, _ orgconfig.SendInvitationInput) error {
			started <- struct{}{}
			<-release
			return nil
		},
	}}, "slow-inv")
	require.Equal(t, http.StatusCreated, code)
	require.Less(t, time.Since(begin), 20*time.Second)
	// the send runs in the background after the response
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background send never started")
	}
	close(release)
}

func TestInvite_AsyncFailingSenderDoesNotFailRequest(t *testing.T) {
	called := make(chan struct{}, 1)
	code := inviteOnce(t, orgconfig.OrgConfig{InvitaionConfig: orgconfig.InvitaionConfig{
		SendInvitationEmail: func(context.Context, orgconfig.SendInvitationInput) error {
			called <- struct{}{}
			return errors.New("smtp down")
		},
	}}, "fail-inv")
	require.Equal(t, http.StatusCreated, code)
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("sender was not called")
	}
}
