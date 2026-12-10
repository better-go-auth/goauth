package muxadapter_test

// Phase 5.5: a mount prefix must not turn off goauth's origin check or response hooks.

import (
	"context"
	"fmt"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/better-go-auth/goauth"
	"github.com/better-go-auth/goauth/adapters/internal/probe"
	muxadapter "github.com/better-go-auth/goauth/adapters/mux"
	"github.com/better-go-auth/goauth/src/config"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestMuxAdapter_PrefixMountKeepsOriginCheckAndHooks(t *testing.T) {
	for _, prefix := range []string{"", "/v1", "/tenant/acme/v2"} {
		t.Run("prefix="+prefix, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:mux_p5_%d?mode=memory&cache=shared", time.Now().UnixNano())), &gorm.Config{Logger: logger.Discard})
			require.NoError(t, err)
			mux := http.NewServeMux()
			api := muxadapter.NewWithPrefix(mux, prefix)
			_, err = goauth.SetupGoAuth(context.Background(), api, goauth.GoAuthOptions{
				AuthConfig: config.AuthConfig{BaseURL: "http://localhost:8080", Secret: "adapter-test-secret-32-bytes-long!!", BasePath: "/api/auth"},
				Store:      gormstore.New(db),
				Plugins:    []plugin.Plugin{probe.Plugin{}},
			})
			require.NoError(t, err)
			srv := httptest.NewServer(mux)
			defer srv.Close()

			post := func(origin string) *http.Response {
				req, _ := http.NewRequest(http.MethodPost, srv.URL+prefix+"/api/auth/probe/mutate", nil)
				req.Header.Set("Cookie", "better-auth.session_token=whatever")
				if origin != "" {
					req.Header.Set("Origin", origin)
				}
				res, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				res.Body.Close()
				return res
			}
			// Step 1: a cross-origin cookie POST is refused, a trusted origin passes
			require.Equal(t, http.StatusForbidden, post("https://evil.example").StatusCode, "cross-origin POST must be rejected")
			ok := post("http://localhost:8080")
			require.Equal(t, http.StatusOK, ok.StatusCode)
			// Step 2: response hooks run on mounted routes
			require.Equal(t, "1", ok.Header.Get(probe.HookHeader), "ResponseHooks did not run under the prefix")
			res, err := http.Get(srv.URL + prefix + "/api/auth/ok")
			require.NoError(t, err)
			res.Body.Close()
			require.Equal(t, "1", res.Header.Get(probe.HookHeader))
		})
	}
}
