package security

// set-active and set-active-team must rewrite the session_data cookie cache: before the fix the client kept
// the cached session of the previous active organization / team until the cache expired.

import (
	"net/http"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	orgconfig "github.com/better-go-auth/goauth/src/plugins/org/config"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// TestOrgSetActive_RefreshesSessionDataCookieCache checks the cached session in the session_data cookie (and a
// get-session served from it) after switching the active organization and the active team.
func TestOrgSetActive_RefreshesSessionDataCookieCache(t *testing.T) {
	cfg := orgconfig.OrgConfig{}
	teamsEnabled(&cfg)
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		Storage: helpers.StorageDBOnly,
		Org:     &cfg,
		Config: func(c *config.AuthConfig) {
			enabled := true
			c.Session.CookieCache = &config.CookieCache{Enabled: &enabled, MaxAge: 5 * time.Minute}
		},
	})
	f := env.CreateOrgWithRoles(t, "ccache")
	owner := f.Owner

	// cached returns the session the session_data cookie of the user's browser holds
	cached := func(t *testing.T) (orgID, teamID string) {
		t.Helper()
		sw, err := env.Auth.Cookies().ReadSessionData(owner.CookieHeader("session_data"))
		if err != nil || sw == nil {
			t.Fatalf("read session_data: %v", err)
		}
		if sw.Session.ActiveOrganizationID != nil {
			orgID = *sw.Session.ActiveOrganizationID
		}
		if sw.Session.ActiveTeamID != nil {
			teamID = *sw.Session.ActiveTeamID
		}
		return orgID, teamID
	}
	// fromCache is get-session answered from the cache alone (only the cache cookie, no session token)
	fromCache := func(t *testing.T) (orgID, teamID string) {
		t.Helper()
		r := owner.Get(t, "/get-session", map[string]string{"Cookie": owner.CookieHeader("session_data")})
		if r.Status != http.StatusOK {
			t.Fatalf("get-session from the cache: %d %s", r.Status, r.Body)
		}
		var body struct {
			Session struct {
				ActiveOrganizationID string `json:"activeOrganizationId"`
				ActiveTeamID         string `json:"activeTeamId"`
			} `json:"session"`
		}
		r.JSON(t, &body)
		return body.Session.ActiveOrganizationID, body.Session.ActiveTeamID
	}

	// Step 1: a second organization, the first one is made active
	r := owner.Post(t, "/organization/create", map[string]any{"name": "ccache two", "slug": f.Slug + "-two", "keepCurrentActiveOrganization": true})
	mustOK(t, r)
	var second struct {
		ID string `json:"id"`
	}
	r.JSON(t, &second)
	mustOK(t, owner.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}))
	if org, _ := cached(t); org != f.ID {
		t.Fatalf("cached active organization before switching = %q, want %q", org, f.ID)
	}

	// Step 2: switching organization rewrites the cache cookie in the set-active response
	r = owner.Post(t, "/organization/set-active", map[string]any{"organizationId": second.ID})
	mustOK(t, r)
	if r.Cookie("better-auth.session_data") == nil {
		t.Fatal("set-active did not send a session_data cookie")
	}
	if org, _ := cached(t); org != second.ID {
		t.Fatalf("cached active organization after set-active = %q, want %q (stale cache)", org, second.ID)
	}
	if org, _ := fromCache(t); org != second.ID {
		t.Fatalf("get-session from the cookie cache after set-active shows %q, want %q", org, second.ID)
	}

	// Step 3: back to the first organization, then an active team
	mustOK(t, owner.Post(t, "/organization/set-active", map[string]any{"organizationId": f.ID}))
	teamID := defaultTeamID(t, env, f.ID)
	r = owner.Post(t, "/organization/set-active-team", map[string]any{"teamId": teamID})
	mustOK(t, r)
	if r.Cookie("better-auth.session_data") == nil {
		t.Fatal("set-active-team did not send a session_data cookie")
	}
	if org, team := cached(t); org != f.ID || team != teamID {
		t.Fatalf("cached (organization, team) after set-active-team = (%q, %q), want (%q, %q)", org, team, f.ID, teamID)
	}
	if org, team := fromCache(t); org != f.ID || team != teamID {
		t.Fatalf("get-session from the cookie cache after set-active-team shows (%q, %q), want (%q, %q)", org, team, f.ID, teamID)
	}

	// Step 4: clearing the active organization clears the cache too (and drops the team with it)
	mustOK(t, owner.Post(t, "/organization/set-active", map[string]any{"organizationId": nil}))
	if org, team := cached(t); org != "" || team != "" {
		t.Fatalf("cached (organization, team) after clearing the organization = (%q, %q), want none", org, team)
	}
}
