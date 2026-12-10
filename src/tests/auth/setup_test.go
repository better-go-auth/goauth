package auth_test

import (
	"context"
	"github.com/better-go-auth/goauth/src/storage/gormstore"
	"net/http"
	"testing"
	"time"

	bettergoauth "github.com/better-go-auth/goauth"
	serv_interfaces "github.com/better-go-auth/goauth/src/app/services/interfaces"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/models/enums"
	accesstokenconfig "github.com/better-go-auth/goauth/src/plugins/access-token/config"
	"github.com/better-go-auth/goauth/src/providers"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/oklog/ulid/v2"
	"gorm.io/gorm"
)

func TestSetupGoAuth_ValidationAndDefaults(t *testing.T) {
	mux := http.NewServeMux()
	api := humago.New(mux, huma.DefaultConfig("Test API", "1.0.0"))

	t.Run("Fails when API is nil", func(t *testing.T) {
		_, err := bettergoauth.SetupGoAuth(context.Background(), nil, bettergoauth.GoAuthOptions{})
		if err == nil {
			t.Fatalf("Expected error when API is nil, got nil")
		}
	})

	t.Run("Fails when Conn is nil", func(t *testing.T) {
		opts := bettergoauth.GoAuthOptions{}
		opts.Secret = "secret"
		opts.BaseURL = "http://localhost:3000"
		_, err := bettergoauth.SetupGoAuth(context.Background(), api, opts)
		if err == nil {
			t.Fatalf("Expected error when Conn is nil, got nil")
		}
	})

	t.Run("Fails when no BaseURL is configured", func(t *testing.T) {
		t.Setenv(config.BaseURLEnvVar, "")
		t.Setenv(config.NextBaseURLEnvVar, "")
		env := helpers.SetupTestEnv(t, true)
		opts := bettergoauth.GoAuthOptions{
			Store: gormstore.New(env.DB),
			AuthConfig: config.AuthConfig{
				Secret: "secret-12345678901234567890123456789012",
			},
		}
		_, err := bettergoauth.SetupGoAuth(context.Background(), api, opts)
		if err == nil {
			t.Fatalf("Expected error when no BaseURL is configured, got nil")
		}
	})

	t.Run("Fails when no secret is configured in production", func(t *testing.T) {
		// better-auth falls back to its public default secret in development and refuses it in production
		t.Setenv(config.SecretEnvVar, "")
		t.Setenv(config.AuthSecretEnvVar, "")
		t.Setenv("NODE_ENV", "production")
		env := helpers.SetupTestEnv(t, true)
		opts := bettergoauth.GoAuthOptions{
			Store: gormstore.New(env.DB),
			AuthConfig: config.AuthConfig{
				BaseURL: "http://localhost:3000",
			},
		}
		_, err := bettergoauth.SetupGoAuth(context.Background(), api, opts)
		if err == nil {
			t.Fatalf("Expected error when no secret is configured, got nil")
		}
	})

	t.Run("Fails when no secret is configured with RequireSecret", func(t *testing.T) {
		t.Setenv(config.SecretEnvVar, "")
		t.Setenv(config.AuthSecretEnvVar, "")
		env := helpers.SetupTestEnv(t, true)
		opts := bettergoauth.GoAuthOptions{
			Store: gormstore.New(env.DB),
			AuthConfig: config.AuthConfig{
				BaseURL:  "http://localhost:3000",
				Advanced: config.Advanced{GoAuth: config.AdvancedGoAuth{RequireSecret: true}},
			},
		}
		if _, err := bettergoauth.SetupGoAuth(context.Background(), api, opts); err == nil {
			t.Fatalf("Expected error when no secret is configured with RequireSecret, got nil")
		}
	})

	t.Run("Applies sensible defaults", func(t *testing.T) {
		opts := config.AuthConfig{}
		opts.Secret = "secret"
		opts.SetDefaults()

		if opts.BasePath != "/api/auth" {
			t.Errorf("Expected BasePath '/api/auth', got %q", opts.BasePath)
		}
		if opts.EmailVerification.GoAuth.CodeExpiresIn != 15*time.Minute {
			t.Errorf("Expected CodeExpiresIn 15m, got %v", opts.EmailVerification.GoAuth.CodeExpiresIn)
		}

		// AccessTokenConfig defaults
		atCfg := accesstokenconfig.DefaultAccessTokenConfig()
		jwt := atCfg.Session.JWT
		if jwt.AccessExpiresIn != 15*time.Minute {
			t.Errorf("unexpected JWT lifetime %v", jwt.AccessExpiresIn)
		}
	})
}

func TestRevocationStore_IsRevoked(t *testing.T) {
	env := helpers.SetupTestEnv(t, true)
	ctx := context.Background()

	testEmail := "test_rev_user@example.com"
	testUser := models.User{
		UserDto: models.UserDto{
			FirstName:     "Rev",
			LastName:      "User",
			Email:         testEmail,
			EmailVerified: true,
			Role:          enums.User,
		},
	}
	if err := env.DB.Create(&testUser).Error; err != nil {
		t.Fatalf("Failed to create test user for revocation tests: %v", err)
	}

	revConf := providers.RevocationConfig{CheckRevocation: true}
	revStore := providers.NewRevocationStore(env.DB, env.SecondaryStorage, revConf)

	t.Run("Empty sessionID is not revoked", func(t *testing.T) {
		revoked, err := revStore.IsRevoked(ctx, "")
		if err != nil || revoked {
			t.Fatalf("Expected false, nil for empty sessionID; got revoked=%v, err=%v", revoked, err)
		}
	})

	t.Run("Active session is not revoked", func(t *testing.T) {
		swu, err := env.Auth.Sessions().Create(ctx, &testUser, serv_interfaces.SessionMeta{}, serv_interfaces.SessionCreateOptions{})
		if err != nil {
			t.Fatalf("Create session failed: %v", err)
		}
		sessionID := swu.Session.ID

		revoked, err := revStore.IsRevoked(ctx, sessionID)
		if err != nil {
			t.Fatalf("IsRevoked returned error: %v", err)
		}
		if revoked {
			t.Fatalf("Expected active session to not be revoked")
		}
	})

	t.Run("Non-existent or deleted session is revoked", func(t *testing.T) {
		revoked, err := revStore.IsRevoked(ctx, "non_existent_session_id")
		if err != nil {
			t.Fatalf("IsRevoked returned error: %v", err)
		}
		if !revoked {
			t.Fatalf("Expected non-existent session to be reported as revoked")
		}
	})

	t.Run("Expired session in DB is revoked", func(t *testing.T) {
		sessionID := ulid.Make().String()
		sess := models.Session{
			Base:      models.Base{ID: sessionID},
			Token:     "refresh-hash-" + sessionID,
			UserID:    testUser.ID,
			ExpiresAt: time.Now().Add(-1 * time.Hour), // expired in past
		}
		if err := env.DB.Create(&sess).Error; err != nil && err != gorm.ErrRecordNotFound {
			t.Fatalf("Failed to create session: %v", err)
		}

		revoked, err := revStore.IsRevoked(ctx, sessionID)
		if err != nil {
			t.Fatalf("IsRevoked returned error: %v", err)
		}
		if !revoked {
			t.Fatalf("Expected expired session to be revoked")
		}
	})
}
