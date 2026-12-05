package services_test

// Phase 4.3 first-use races: a challenge without a counter row and a user without a TOTP step row get
// their row from an atomic insert-if-absent, so the first use is as safe as later ones. Runs on sqlite,
// postgres and mysql (the server engines are skipped under -short or without Docker).

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/app/repository/gormauth"
	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/models"
	core_migration "github.com/better-go-auth/goauth/src/models/migration/core-migration"
	"github.com/better-go-auth/goauth/src/plugins/pluginkit"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
	"github.com/better-go-auth/goauth/src/plugins/two-factor/services"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// raceService returns a Service (and its repositories) on a fresh database of the engine.
func raceService(t *testing.T, d helpers.DatabaseType, attempts int) (*services.Service, repo_interfaces.IAuthRepos) {
	t.Helper()
	db := helpers.OpenIsolatedDB(t, d, nil)
	if d == helpers.DBTypeSQLite {
		// a shared-cache in-memory database answers "table is locked" to concurrent connections; one connection
		// serializes the requests (the engines with real concurrency are postgres and mysql)
		sqlDB, _ := db.DB()
		sqlDB.SetMaxOpenConns(1)
	}
	if err := core_migration.NewGORMAdminMigrator(db).Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	repos := gormauth.NewAuthRepos(db)
	cfg := tfconfig.Config{ChallengeAllowedAttempts: attempts, TwoFactorCookieMaxAge: time.Hour}
	return services.New(cfg, &pluginkit.Kit{Repos: repos}, nil), repos
}

func forEachRaceDialect(t *testing.T, fn func(t *testing.T, d helpers.DatabaseType)) {
	t.Helper()
	for _, d := range helpers.AllDatabaseTypes {
		t.Run(string(d), func(t *testing.T) { fn(t, d) })
	}
}

// TestCountFailedAttempt_ConcurrentFirstGuessesAreCountedExactly: a challenge created without a counter
// row (by better-auth or an older goauth) still counts every concurrent first guess.
func TestCountFailedAttempt_ConcurrentFirstGuessesAreCountedExactly(t *testing.T) {
	forEachRaceDialect(t, func(t *testing.T, d helpers.DatabaseType) {
		const guesses = 8
		const identifier = "2fa-challenge-1"
		// the limit is above the guesses so the challenge stays alive and the counter can be read back
		s, repos := raceService(t, d, guesses+5)
		ctx := context.Background()
		// the challenge row exists, its counter row does not
		if _, err := repos.UpsertVerificationValue(ctx, &models.Verification{
			Identifier: identifier, Value: "user-1", UserID: "user-1", ExpiresAt: time.Now().Add(time.Hour).UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < guesses; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				s.CountFailedAttempt(ctx, "user-1", identifier)
			}()
		}
		close(start)
		wg.Wait()

		rec, err := s.AttemptsRow(ctx, identifier)
		if err != nil || rec == nil {
			t.Fatalf("counter row missing: %v", err)
		}
		if n, _ := strconv.Atoi(rec.Value); n != guesses {
			t.Fatalf("counter = %s, want %d (guesses were lost)", rec.Value, guesses)
		}
		if ch, _ := s.ChallengeRow(ctx, identifier); ch == nil {
			t.Fatal("challenge was revoked below the limit")
		}
	})
}

// TestAcceptTOTPStep_ConcurrentFirstUseOfOneCodeSucceedsOnce: the step row of a user who enabled 2FA before
// replay protection existed is created atomically, so two simultaneous first sign-ins with one code let
// exactly one through.
func TestAcceptTOTPStep_ConcurrentFirstUseOfOneCodeSucceedsOnce(t *testing.T) {
	forEachRaceDialect(t, func(t *testing.T, d helpers.DatabaseType) {
		const racers = 8
		s, _ := raceService(t, d, 5)
		ctx := context.Background()
		// no step row exists for the user
		var accepted atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, err := s.AcceptTOTPStep(ctx, "user-2", 12345)
				if err != nil {
					t.Errorf("AcceptTOTPStep: %v", err)
					return
				}
				if ok {
					accepted.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if got := accepted.Load(); got != 1 {
			t.Fatalf("%d concurrent first sign-ins accepted the same code, want exactly 1", got)
		}
		// a newer step is accepted, the same step is refused
		if ok, _ := s.AcceptTOTPStep(ctx, "user-2", 12346); !ok {
			t.Fatal("newer step refused")
		}
		if ok, _ := s.AcceptTOTPStep(ctx, "user-2", 12346); ok {
			t.Fatal("replay of the newer step accepted")
		}
	})
}
