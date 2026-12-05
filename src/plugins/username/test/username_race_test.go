package test

// A username can be taken between the availability check and the insert / update (two requests racing for the
// same name). The unique index then rejects the loser, which must answer USERNAME_IS_ALREADY_TAKEN like the
// sequential path instead of a 500. Runs on sqlite, postgres and mysql.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"

	"github.com/better-go-auth/goauth/src/app/repository/gormauth"
	"github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins/username"
	usernameconfig "github.com/better-go-auth/goauth/src/plugins/username/config"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// openRaceDB opens a private database of the engine. SQLite uses a file with a busy timeout and a single
// connection, because the shared in-memory cache answers concurrent writers "table is locked" (a SQLite
// locking artifact that has nothing to do with the unique index).
func openRaceDB(t *testing.T, dbType helpers.DatabaseType) *gorm.DB {
	t.Helper()
	if dbType != helpers.DBTypeSQLite {
		return helpers.OpenIsolatedDB(t, dbType, nil)
	}
	db, err := gorm.Open(sqlite.Open("file:"+filepath.Join(t.TempDir(), "race.db")+"?_busy_timeout=10000"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
}

// newHarnessOnDB is newHarness on a private database of the given engine.
func newHarnessOnDB(t *testing.T, dbType helpers.DatabaseType) *harness {
	t.Helper()
	p := username.New(usernameconfig.UsernameConfig{})
	s := compattest.NewServer(t,
		compattest.WithDB(openRaceDB(t, dbType)),
		compattest.WithPlugin(p),
		compattest.WithConfig(func(c *config.AuthConfig) {
			c.BaseURL = "http://localhost:3000"
			c.TrustedOrigins = append(c.TrustedOrigins, "http://127.0.0.1:*", "http://localhost:*")
		}),
	)
	s.Client.Jar = nil
	return &harness{Server: s, plugin: p}
}

// TestUsernameRace_RepositoryReportsTakenUsername: a write that skipped the availability check is rejected by
// the unique index and the repository reports USERNAME_IS_ALREADY_TAKEN (create and update), on every engine.
func TestUsernameRace_RepositoryReportsTakenUsername(t *testing.T) {
	for _, dbType := range helpers.AllDatabaseTypes {
		t.Run(string(dbType), func(t *testing.T) {
			h := newHarnessOnDB(t, dbType)
			repo := gormauth.NewUserRepo(h.DB)
			ctx := context.Background()
			h.mustSignUp(t, "race-owner@example.com", map[string]any{"username": "race_owner"})
			other, _ := h.mustSignUp(t, "race-other@example.com", map[string]any{"username": "race_other"})

			// Step 1: insert with the owner's username
			taken := "race_owner"
			_, err := repo.CreateUser(ctx, &models.User{UserDto: models.UserDto{Name: "Dup", Email: "race-dup@example.com", Username: &taken}})
			if !errors.Is(err, autherr.ErrUsernameTaken) {
				t.Fatalf("CreateUser with a taken username: %v, want USERNAME_IS_ALREADY_TAKEN", err)
			}
			// Step 2: a duplicate email is not a username conflict
			free := "race_free"
			_, err = repo.CreateUser(ctx, &models.User{UserDto: models.UserDto{Name: "Dup", Email: "race-owner@example.com", Username: &free}})
			if err == nil || errors.Is(err, autherr.ErrUsernameTaken) {
				t.Fatalf("CreateUser with a taken email: %v, want a non-username error", err)
			}
			// Step 3: update to the owner's username
			_, err = repo.UpdateUser(ctx, other.User.ID, map[string]any{"Username": &taken})
			if !errors.Is(err, autherr.ErrUsernameTaken) {
				t.Fatalf("UpdateUser to a taken username: %v, want USERNAME_IS_ALREADY_TAKEN", err)
			}
			// Step 4: a taken email on update is not a username conflict either
			_, err = repo.UpdateUser(ctx, other.User.ID, map[string]any{"Email": "race-owner@example.com"})
			if err == nil || errors.Is(err, autherr.ErrUsernameTaken) {
				t.Fatalf("UpdateUser to a taken email: %v, want a non-username error", err)
			}
		})
	}
}

// TestUsernameRace_ConcurrentSignUpAndUpdate: concurrent sign-ups (and then concurrent update-user calls)
// for one username produce exactly one success and answer the others 400 USERNAME_IS_ALREADY_TAKEN, never 500.
func TestUsernameRace_ConcurrentSignUpAndUpdate(t *testing.T) {
	const workers = 8
	for _, dbType := range helpers.AllDatabaseTypes {
		t.Run(string(dbType), func(t *testing.T) {
			h := newHarnessOnDB(t, dbType)
			results := make([]*compattest.Response, workers)
			var wg sync.WaitGroup
			// race runs fn(i) for every worker at once and checks one success, the rest USERNAME_IS_ALREADY_TAKEN
			race := func(what string, fn func(i int) *compattest.Response) {
				start := make(chan struct{})
				for i := 0; i < workers; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						results[i] = fn(i)
					}()
				}
				close(start)
				wg.Wait()
				ok := 0
				for _, r := range results {
					if r.Status == http.StatusOK {
						ok++
						continue
					}
					expectError(t, r, http.StatusBadRequest, "USERNAME_IS_ALREADY_TAKEN")
				}
				if ok != 1 {
					t.Fatalf("successful concurrent %s = %d, want exactly 1", what, ok)
				}
			}

			// Step 1: concurrent sign-ups, all with the same username
			race("sign-ups", func(i int) *compattest.Response {
				return h.signUp(t, fmt.Sprintf("race-%d@example.com", i), map[string]any{"username": "Race_Name"})
			})

			// Step 2: users without a username race to change to one
			cookies := make([]string, workers)
			for i := range cookies {
				_, cookies[i] = h.mustSignUp(t, fmt.Sprintf("race-up-%d@example.com", i), nil)
			}
			race("updates", func(i int) *compattest.Response {
				return h.Post(t, "/api/auth/update-user", map[string]any{"username": "Race_Update"}, withCookie(cookies[i]))
			})
		})
	}
}
