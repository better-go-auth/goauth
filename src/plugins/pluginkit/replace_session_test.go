package pluginkit_test

// Phase 2, item 2.7 (finding N15): Kit.ReplaceSession carries the active team over and reports a failed
// revocation of the old session instead of leaving two live sessions behind.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/better-go-auth/goauth/src/app/repository/gormauth"
	sessionsvc "github.com/better-go-auth/goauth/src/app/services/session"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	core_migration "github.com/better-go-auth/goauth/src/models/migration/core-migration"
	"github.com/better-go-auth/goauth/src/plugins/pluginkit"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
	"github.com/better-go-auth/goauth/src/providers/sec-storage/memory"
	"github.com/google/uuid"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// flakyStore fails Delete for the key in failKey (when set).
type flakyStore struct {
	sec_storage.SecondaryStorage
	failKey atomic.Value
}

func (s *flakyStore) Delete(ctx context.Context, key string) error {
	if k, _ := s.failKey.Load().(string); k != "" && k == key {
		return errors.New("storage unavailable")
	}
	return s.SecondaryStorage.Delete(ctx, key)
}

// replaceKit returns a Kit on SQLite + secondary storage (flaky deletes) and a user.
func replaceKit(t *testing.T) (*pluginkit.Kit, *flakyStore, *models.User) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:replace_%s?mode=memory&cache=shared", uuid.NewString())), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := core_migration.NewGORMAdminMigrator(db).Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	user := &models.User{UserDto: models.UserDto{FirstName: "R", Email: "replace@example.com", Role: "user"}}
	if err := db.Create(user).Error; err != nil {
		t.Fatal(err)
	}
	mem, err := memory.NewSecondaryStorage()
	if err != nil {
		t.Fatal(err)
	}
	store := &flakyStore{SecondaryStorage: mem}
	conf := config.AuthConfig{}
	conf.SetDefaults()
	repos := gormauth.NewAuthRepos(db)
	mgr := sessionsvc.NewManager(conf.Session, repos, repos, store, nil)
	return &pluginkit.Kit{Conf: conf, Repos: repos, Sessions: mgr, Store: store}, store, user
}

func TestReplaceSession_CopiesActiveTeamAndOrg(t *testing.T) {
	kit, _, user := replaceKit(t)
	ctx := context.Background()
	// Step 1: a session with an active organization and team
	org, team := "org-1", "team-1"
	old, err := kit.Sessions.Create(ctx, user, sessionsvc.Meta{}, sessionsvc.CreateOptions{ActiveOrganizationID: &org})
	if err != nil {
		t.Fatal(err)
	}
	old, err = kit.Sessions.UpdatePatch(ctx, old, config.SessionPatch{ActiveTeamID: &team})
	if err != nil {
		t.Fatal(err)
	}
	// Step 2: the replacement carries both; the old session is gone
	sw, err := kit.ReplaceSession(ctx, old, user)
	if err != nil {
		t.Fatal(err)
	}
	if sw.Session.ActiveTeamID == nil || *sw.Session.ActiveTeamID != team {
		t.Fatalf("activeTeamId = %v, want %s", sw.Session.ActiveTeamID, team)
	}
	if sw.Session.ActiveOrganizationID == nil || *sw.Session.ActiveOrganizationID != org {
		t.Fatalf("activeOrganizationId = %v, want %s", sw.Session.ActiveOrganizationID, org)
	}
	if got, _ := kit.Sessions.Get(ctx, old.Session.Token); got != nil {
		t.Fatal("old session still live")
	}
}

// TestReplaceSession_ReturnsDeleteError is the N15 regression: before the fix a failed revocation of the old
// (e.g. pre-2FA) session was ignored, so it silently stayed valid next to the new one.
func TestReplaceSession_ReturnsDeleteError(t *testing.T) {
	kit, store, user := replaceKit(t)
	ctx := context.Background()
	old, err := kit.Sessions.Create(ctx, user, sessionsvc.Meta{}, sessionsvc.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Step 1: revoking the old session fails
	store.failKey.Store(old.Session.Token)
	sw, err := kit.ReplaceSession(ctx, old, user)
	if err == nil || sw != nil {
		t.Fatalf("ReplaceSession = %+v, %v; want the delete error", sw, err)
	}
	// Step 2: no second live session was left behind (only the old one, which could not be revoked)
	list, err := kit.Sessions.List(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != old.Session.ID {
		t.Fatalf("live sessions = %+v, want only the old one", list)
	}
}
