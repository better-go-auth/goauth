package fiberadapter_test

// Phase 5.5: Fiber keeps every Set-Cookie header separate, and a group mount keeps the origin check and hooks.

import (
	"context"
	"fmt"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/better-go-auth/goauth"
	fiberadapter "github.com/better-go-auth/goauth/adapters/fiber"
	"github.com/better-go-auth/goauth/adapters/internal/probe"
	"github.com/better-go-auth/goauth/src/config"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/danielgtaylor/huma/v2"
	fiber "github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupProbe(t *testing.T, mount func(app *fiber.App) (api huma.API)) *fiber.App {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:fiber_p5_%d?mode=memory&cache=shared", time.Now().UnixNano())), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	app := fiber.New()
	_, err = goauth.SetupGoAuth(context.Background(), mount(app), goauth.GoAuthOptions{
		AuthConfig: config.AuthConfig{BaseURL: "http://localhost:8080", Secret: "adapter-test-secret-32-bytes-long!!", BasePath: "/api/auth"},
		Store:      gormstore.New(db),
		Plugins:    []plugin.Plugin{probe.Plugin{}},
	})
	require.NoError(t, err)
	return app
}

// TestFiberAdapter_SeparateSetCookieHeaders: a response with two cookies has two Set-Cookie header lines,
// not one comma-joined (invalid) line.
func TestFiberAdapter_SeparateSetCookieHeaders(t *testing.T) {
	app := setupProbe(t, func(app *fiber.App) huma.API { return fiberadapter.New(app) })
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/api/auth/probe/cookies", nil))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	lines := resp.Header.Values("Set-Cookie")
	require.Len(t, lines, 2, "Set-Cookie lines: %q", lines)
	cs := resp.Cookies()
	names := []string{}
	for _, c := range cs {
		names = append(names, c.Name)
	}
	require.ElementsMatch(t, []string{"probe_a", "probe_b"}, names)
	for _, l := range lines {
		require.False(t, strings.Contains(l, "probe_a") && strings.Contains(l, "probe_b"), "cookies joined in one header: %q", l)
	}
}

// TestFiberAdapter_GroupMountKeepsOriginCheckAndHooks: mounted on a /v1 group the origin check still runs and
// the response hooks still stamp responses.
func TestFiberAdapter_GroupMountKeepsOriginCheckAndHooks(t *testing.T) {
	app := setupProbe(t, func(app *fiber.App) huma.API { return fiberadapter.NewWithGroup(app, app.Group("/v1")) })
	do := func(method, path, origin string) *http.Response {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Cookie", "better-auth.session_token=whatever")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := app.Test(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}
	require.Equal(t, http.StatusForbidden, do(http.MethodPost, "/v1/api/auth/probe/mutate", "https://evil.example").StatusCode)
	ok := do(http.MethodPost, "/v1/api/auth/probe/mutate", "http://localhost:8080")
	require.Equal(t, http.StatusOK, ok.StatusCode)
	require.Equal(t, "1", ok.Header.Get(probe.HookHeader), "ResponseHooks did not run under the group")
	// and the cookies are still separate through the hook layer
	resp := do(http.MethodGet, "/v1/api/auth/probe/cookies", "")
	require.Len(t, resp.Header.Values("Set-Cookie"), 2)
}
