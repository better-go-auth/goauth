package session

import (
	"context"
	"time"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models/dtos"
)

// Config returns the session configuration.
func (mgr *Manager) Config() config.Session { return mgr.conf }

func (mgr *Manager) storeInDB() bool {
	return mgr.secStore == nil || mgr.conf.StoreInDatabase()
}

// dbIsAuthoritative reports whether the DB session rows are the live sessions: sessions are stored in the DB
// and revocation deletes the rows. With secondary storage plus PreserveSessionInDatabase the rows outlive
// revocation, so only secondary storage says which sessions are live.
func (mgr *Manager) dbIsAuthoritative() bool {
	return mgr.storeInDB() && !(mgr.secStore != nil && mgr.conf.PreserveSessionInDatabase)
}

// CleanupExpired deletes expired session rows.
func (mgr *Manager) CleanupExpired(ctx context.Context) error {
	return mgr.sessionsRepo.DeleteExpiredSessions(ctx)
}

// checks if the session is expired
func (mgr *Manager) expired(sw *dtos.SessionWithUser) bool {
	return !time.Time(sw.Session.ExpiresAt).After(mgr.now())
}

func asBytes(v any) ([]byte, bool) {
	switch x := v.(type) {
	case string:
		return []byte(x), true
	case []byte:
		return x, true
	}
	return nil, false
}

// isNotFound delegates to autherr.IsNotFound, the shared status-based check.
func isNotFound(err error) bool {
	return autherr.IsNotFound(err)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// IsFresh reports whether the session was created within FreshAge (negative FreshAge disables the check).
func (mgr *Manager) IsFresh(sw *dtos.SessionWithUser) bool {
	// 1. if FreshAge is negative, freshness check is disabled
	if mgr.conf.FreshAge < 0 {
		return true
	}

	// 2. check if time since CreatedAt is within FreshAge window
	return mgr.now().Sub(time.Time(sw.Session.CreatedAt)) < mgr.conf.FreshAge
}
