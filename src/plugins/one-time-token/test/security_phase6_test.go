package test

// Phase 6.6 regression tests: a custom-hasher token store without a Hash function fails at init (it used to
// silently store tokens in plain text), and the service refuses to hash with it.

import (
	"context"
	"fmt"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"net/http"
	"strings"
	"testing"

	goauth "github.com/better-go-auth/goauth"
	"github.com/better-go-auth/goauth/src/config"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	onetimetoken "github.com/better-go-auth/goauth/src/plugins/one-time-token"
	ottconfig "github.com/better-go-auth/goauth/src/plugins/one-time-token/config"
	"github.com/better-go-auth/goauth/src/plugins/one-time-token/services"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestStoreToken_CustomHasherWithoutHashFailsAtInit(t *testing.T) {
	cases := []struct {
		name    string
		store   ottconfig.StoreTokenConfig
		wantErr bool
	}{
		{"custom mode without Hash", ottconfig.StoreTokenConfig{Mode: ottconfig.StoreTokenCustom}, true},
		{"custom mode with Hash", ottconfig.StoreTokenConfig{Mode: ottconfig.StoreTokenCustom, Hash: func(s string) (string, error) { return "h" + s, nil }}, false},
		{"Hash alone implies custom mode", ottconfig.StoreTokenConfig{Hash: func(s string) (string, error) { return "h" + s, nil }}, false},
		{"plain", ottconfig.StoreTokenConfig{Mode: ottconfig.StoreTokenPlain}, false},
		{"hashed", ottconfig.StoreTokenConfig{Mode: ottconfig.StoreTokenHashed}, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:ott_init_%d?mode=memory&cache=private", i)), &gorm.Config{Logger: logger.Discard})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			api := humago.New(mux, huma.DefaultConfig("ott init", "test"))
			_, err = goauth.SetupGoAuth(context.Background(), api, goauth.GoAuthOptions{
				Store:      gormstore.New(db),
				Plugins:    []plugin.Plugin{onetimetoken.New(ottconfig.OneTimeTokenConfig{StoreToken: tc.store})},
				AuthConfig: config.AuthConfig{BaseURL: "http://localhost:3000", Secret: "a-secret-that-is-long-enough-123456"},
			})
			switch {
			case tc.wantErr && (err == nil || !strings.Contains(err.Error(), "Hash")):
				t.Fatalf("setup error = %v, want one naming the missing Hash", err)
			case !tc.wantErr && err != nil:
				t.Fatalf("unexpected setup error: %v", err)
			}
		})
	}
}

// TestStoredToken_CustomWithoutHashDoesNotFallBackToPlain: even a service built directly never returns the
// plain token for a custom-hasher store without Hash.
func TestStoredToken_CustomWithoutHashDoesNotFallBackToPlain(t *testing.T) {
	svc := services.NewOneTimeTokenService(ottconfig.OneTimeTokenConfig{StoreToken: ottconfig.StoreTokenConfig{Mode: ottconfig.StoreTokenCustom}}, nil)
	if got, err := svc.StoredToken("secret-token"); err == nil || got != "" {
		t.Fatalf("StoredToken = %q, %v; want an error and no value", got, err)
	}
}
