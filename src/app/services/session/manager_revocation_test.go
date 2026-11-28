package session

// Phase 2 (revocation and session integrity) unit tests for the session manager:
//   - 2.1 (A HIGH-02 / C1): with secondary storage + PreserveSessionInDatabase a cache miss means no session;
//     without preserve the DB fallback still covers cache evictions;
//   - 2.2 (A Medium 5b): Get's cache backfill is tracked in the active-sessions index;
//   - 2.3 (C4): a user-lookup DB error in Get is returned, not turned into "no session";
//   - 2.4 (A HIGH-05): DeleteUserSessions fires SessionRevoked for every session it removes;
//   - 2.7 (N15): Create carries ActiveTeamID;
//   - 2.10 (C10): impersonation sessions are never refreshed.

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/plugins"
)

// bothPreserve is secondary storage + DB rows kept after revocation.
var bothPreserve = config.Session{StoreSessionInDatabase: true, StoreSessionInDatabaseSet: true, PreserveSessionInDatabase: true}

// TestPreserveSessionInDatabase_RevokedSessionIsNotResurrected is the A HIGH-02 regression: before the fix the
// kept DB row was read back on the cache miss, re-cached, and the revoked session lived on.
func TestPreserveSessionInDatabase_RevokedSessionIsNotResurrected(t *testing.T) {
	f := newFixture(t, bothPreserve, true)
	ctx := context.Background()
	a, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})
	b, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})

	// Step 1: Delete keeps the row (audit trail) but Get and List no longer see the session
	if err := f.mgr.Delete(ctx, a.Session.Token); err != nil {
		t.Fatal(err)
	}
	if f.rows(t) != 2 {
		t.Fatalf("preserve must keep the rows, have %d", f.rows(t))
	}
	if got, err := f.mgr.Get(ctx, a.Session.Token); err != nil || got != nil {
		t.Fatalf("revoked session resurrected: %+v %v", got, err)
	}
	if cached, _ := f.mgr.fromStore(ctx, a.Session.Token); cached != nil {
		t.Fatal("revoked session was re-cached")
	}
	list, err := f.mgr.List(ctx, f.user.ID)
	if err != nil || len(list) != 1 || list[0].ID != b.Session.ID {
		t.Fatalf("List = %+v %v, want only the live session", list, err)
	}

	// Step 2: DeleteUserSessions revokes the rest the same way
	if err := f.mgr.DeleteUserSessions(ctx, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.mgr.Get(ctx, b.Session.Token); got != nil {
		t.Fatal("session revoked by DeleteUserSessions resurrected")
	}
	if list, _ := f.mgr.List(ctx, f.user.ID); len(list) != 0 {
		t.Fatalf("List after DeleteUserSessions = %+v", list)
	}
}

// TestStoreInDatabaseWithoutPreserve_CacheEvictionFallsBack: the DB stays authoritative without preserve, so
// an evicted cache entry is served from the DB (better-auth semantics for storeSessionInDatabase=true).
func TestStoreInDatabaseWithoutPreserve_CacheEvictionFallsBack(t *testing.T) {
	f := newFixture(t, config.Session{StoreSessionInDatabase: true, StoreSessionInDatabaseSet: true}, true)
	ctx := context.Background()
	sw, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})
	_ = f.mgr.secStore.Delete(ctx, sw.Session.Token)
	if got, err := f.mgr.Get(ctx, sw.Session.Token); err != nil || got == nil {
		t.Fatalf("DB fallback after eviction: %+v %v", got, err)
	}
	// and a revoked session (row deleted) stays dead
	if err := f.mgr.Delete(ctx, sw.Session.Token); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.mgr.Get(ctx, sw.Session.Token); got != nil {
		t.Fatal("revoked session is live")
	}
}

// TestGetBackfill_IsTrackedAndRevokedByDeleteUserSessions is the A Medium 5b regression: before the fix the
// backfilled cache entry was missing from the active-sessions index, so DeleteUserSessions (ban, password
// reset) left it cached and the session stayed valid.
func TestGetBackfill_IsTrackedAndRevokedByDeleteUserSessions(t *testing.T) {
	f := newFixture(t, config.Session{StoreSessionInDatabase: true, StoreSessionInDatabaseSet: true}, true)
	ctx := context.Background()
	sw, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})
	tok := sw.Session.Token

	// Step 1: evict the cache entry and the index (cache restart / eviction), then read through the DB
	_ = f.mgr.secStore.Delete(ctx, tok)
	_ = f.mgr.secStore.Delete(ctx, activeKey(f.user.ID))
	if got, _ := f.mgr.Get(ctx, tok); got == nil {
		t.Fatal("DB fallback failed")
	}

	// Step 2: the backfill is in the index
	tracked := false
	for _, e := range f.mgr.activeList(ctx, f.user.ID) {
		tracked = tracked || e.Token == tok
	}
	if !tracked {
		t.Fatal("backfilled session is not in the active-sessions index")
	}

	// Step 3: DeleteUserSessions removes the cached copy too, so the session is dead
	if err := f.mgr.DeleteUserSessions(ctx, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if cached, _ := f.mgr.fromStore(ctx, tok); cached != nil {
		t.Fatal("backfilled cache entry survived DeleteUserSessions")
	}
	if got, _ := f.mgr.Get(ctx, tok); got != nil {
		t.Fatal("session live after DeleteUserSessions")
	}
}

// TestDeleteUserSessions_RemovesUntrackedCacheEntries: even an entry that is not in the index (written by an
// older version, or lost to a racing index update) is removed, through the DB row list.
func TestDeleteUserSessions_RemovesUntrackedCacheEntries(t *testing.T) {
	f := newFixture(t, config.Session{StoreSessionInDatabase: true, StoreSessionInDatabaseSet: true}, true)
	ctx := context.Background()
	sw, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})
	_ = f.mgr.secStore.Delete(ctx, activeKey(f.user.ID))
	if err := f.mgr.DeleteUserSessions(ctx, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.mgr.Get(ctx, sw.Session.Token); got != nil {
		t.Fatal("untracked cached session survived DeleteUserSessions")
	}
}

// failingUsers fails FindUserByID with err (when set) and otherwise delegates.
type failingUsers struct {
	repo_interfaces.IUserRepo
	err error
}

func (u failingUsers) FindUserByID(ctx context.Context, id string) (*models.User, error) {
	if u.err != nil {
		return nil, u.err
	}
	return u.IUserRepo.FindUserByID(ctx, id)
}

// TestGet_UserLookupErrorIsReturned is the C4 regression: before the fix a DB error while loading the user
// was reported as "no session", and get-session then cleared the client's cookies during an outage.
func TestGet_UserLookupErrorIsReturned(t *testing.T) {
	f := newFixture(t, config.Session{}, false)
	ctx := context.Background()
	sw, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})

	// Step 1: a DB error surfaces
	dbDown := errors.New("db down")
	f.mgr.usersRepo = failingUsers{IUserRepo: f.mgr.usersRepo, err: dbDown}
	if got, err := f.mgr.Get(ctx, sw.Session.Token); !errors.Is(err, dbDown) || got != nil {
		t.Fatalf("Get = %+v, %v; want the DB error", got, err)
	}

	// Step 2: a deleted user still means "no session"
	f.mgr.usersRepo = failingUsers{IUserRepo: f.mgr.usersRepo.(failingUsers).IUserRepo}
	if err := f.db.Delete(&models.User{}, "id = ?", f.user.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got, err := f.mgr.Get(ctx, sw.Session.Token); err != nil || got != nil {
		t.Fatalf("Get for a deleted user = %+v, %v; want nil, nil", got, err)
	}
}

// revokedRecorder records the SessionRevoked hooks.
type revokedRecorder struct {
	mu       sync.Mutex
	sessions []models.Session
}

func (r *revokedRecorder) hooks() plugins.HookRegistry {
	h := plugins.NewHookRegistry()
	h.OnSessionRevoked(func(_ context.Context, s *models.Session) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.sessions = append(r.sessions, *s)
		return nil
	})
	return h
}

func (r *revokedRecorder) ids() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, s.ID)
	}
	sort.Strings(out)
	return out
}

// TestDeleteUserSessions_FiresSessionRevokedPerSession is the A HIGH-05 regression (hook part): before the
// fix DeleteUserSessions fired no hook, so the access-token blacklist never saw ban / password-reset revocations.
func TestDeleteUserSessions_FiresSessionRevokedPerSession(t *testing.T) {
	for name, tc := range map[string]struct {
		conf      config.Session
		withStore bool
	}{
		"db only":               {config.Session{}, false},
		"secondary only":        {config.Session{StoreSessionInDatabase: false, StoreSessionInDatabaseSet: true}, true},
		"db + secondary":        {config.Session{StoreSessionInDatabase: true, StoreSessionInDatabaseSet: true}, true},
		"db + secondary + keep": {bothPreserve, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, tc.conf, tc.withStore)
			rec := &revokedRecorder{}
			f.mgr.hooks = rec.hooks()
			ctx := context.Background()
			// Step 1: two sessions
			a, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})
			b, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})
			// Step 2: one hook call per session, with its id
			if err := f.mgr.DeleteUserSessions(ctx, f.user.ID); err != nil {
				t.Fatal(err)
			}
			want := []string{a.Session.ID, b.Session.ID}
			sort.Strings(want)
			got := rec.ids()
			if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
				t.Fatalf("SessionRevoked ids = %v, want %v", got, want)
			}
		})
	}
}

// TestCreate_CarriesActiveTeamID: CreateOptions.ActiveTeamID lands on the session (used by ReplaceSession).
func TestCreate_CarriesActiveTeamID(t *testing.T) {
	f := newFixture(t, config.Session{}, false)
	team := "team-1"
	sw, err := f.mgr.Create(context.Background(), f.user, Meta{}, CreateOptions{ActiveTeamID: &team})
	if err != nil || sw.Session.ActiveTeamID == nil || *sw.Session.ActiveTeamID != team {
		t.Fatalf("session = %+v, %v", sw, err)
	}
}

// TestShouldRefresh_SkipsImpersonationSessions is the C10 regression: a 1h impersonation session is "due"
// for the sliding refresh at once (its expiry is far below ExpiresIn - UpdateAge), so before the fix the
// first get-session pushed it to now + 7 days.
func TestShouldRefresh_SkipsImpersonationSessions(t *testing.T) {
	f := newFixture(t, config.Session{}, false)
	ctx := context.Background()
	admin := "admin-id"
	imp, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{ImpersonatedBy: &admin, ExpiresIn: time.Hour})
	if f.mgr.ShouldRefresh(imp, false) {
		t.Fatal("impersonation session would be refreshed")
	}
	// a normal session past UpdateAge still refreshes
	normal, _ := f.mgr.Create(ctx, f.user, Meta{}, CreateOptions{})
	aged := *normal
	aged.Session.ExpiresAt = dtos.Time(time.Time(normal.Session.ExpiresAt).Add(-25 * time.Hour))
	if !f.mgr.ShouldRefresh(&aged, false) {
		t.Fatal("normal session past UpdateAge must refresh")
	}
}
