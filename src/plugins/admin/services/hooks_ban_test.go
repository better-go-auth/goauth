package services

// Phase 2, item 2.5 (finding N4): the admin BeforeSessionCreate ban check fails closed on DB errors.

import (
	"context"
	"errors"
	"testing"
	"time"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins/admin/repository"
)

// banRepo answers GetUserByID with user / err and records UnbanUser calls.
type banRepo struct {
	repository.IAdminRepo
	user     *models.User
	err      error
	unbanned string
}

func (r *banRepo) GetUserByID(context.Context, string) (*models.User, error) { return r.user, r.err }

func (r *banRepo) UnbanUser(_ context.Context, id string) (*models.User, error) {
	r.unbanned = id
	return r.user, nil
}

// user builds a models.User with the ban fields set.
func user(banned bool, expires *time.Time) *models.User {
	u := &models.User{Base: models.Base{ID: "u1"}}
	u.Banned, u.BanExpires = banned, expires
	return u
}

func TestBeforeSessionCreate_BanCheck(t *testing.T) {
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	dbDown := errors.New("db timeout")
	for name, tc := range map[string]struct {
		repo      *banRepo
		wantErr   error // nil = session allowed
		wantUnban bool
	}{
		// the N4 regression: before the fix a DB error let the (possibly banned) user through
		"db error fails closed":     {repo: &banRepo{err: dbDown}, wantErr: dbDown},
		"missing user is allowed":   {repo: &banRepo{err: autherr.ErrUserNotFound}},
		"not banned is allowed":     {repo: &banRepo{user: user(false, nil)}},
		"banned is rejected":        {repo: &banRepo{user: user(true, nil)}, wantErr: autherr.ErrBannedUser},
		"active timed ban rejected": {repo: &banRepo{user: user(true, &future)}, wantErr: autherr.ErrBannedUser},
		"expired ban is lifted":     {repo: &banRepo{user: user(true, &past)}, wantUnban: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := NewAdminHookService(tc.repo)
			err := h.BeforeSessionCreate(context.Background(), &models.Session{UserID: "u1"}, nil)
			if tc.wantErr == nil && err != nil {
				t.Fatalf("err = %v, want session allowed", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantUnban != (tc.repo.unbanned == "u1") {
				t.Fatalf("unbanned = %q, want unban %v", tc.repo.unbanned, tc.wantUnban)
			}
		})
	}
}
