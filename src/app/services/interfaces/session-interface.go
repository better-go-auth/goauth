package interfaces

import (
	"context"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	authdtos "github.com/better-go-auth/goauth/src/models/dtos"
)

// ─── Normal Better-Auth Service Interfaces ─────────────────────────────────────

// SessionMeta is request metadata stored on new sessions.
type SessionMeta struct {
	IPAddress string
	UserAgent string
}

// SessionCreateOptions customises a new session.
type SessionCreateOptions struct {
	// DontRemember creates a 1-day session that is never refreshed (rememberMe=false).
	DontRemember           bool
	ExpiresIn              time.Duration
	ImpersonatedBy         *string
	ActiveOrganizationID   *string
	ActiveOrganizationType *string
	ID                     string
	ActiveOrganizationRole *string
	// ActiveTeamID is the active team of the new session (carried over when a session is replaced).
	ActiveTeamID *string
	DeviceToken  string
	// DeferSingleSession postpones Session.GoAuth.SingleSession for a credential sign-in whose
	// AfterSignIn interceptors (two-factor) have not run yet: the other sessions are revoked by the
	// OnSignInComplete hook once the sign-in is complete. Ignored when the manager has no hook registry.
	DeferSingleSession bool
}

// ISessionService defines normal Better-Auth session operations (implemented by session.Manager).
type ISessionManager interface {
	UpdatePatch(ctx context.Context, swu *authdtos.SessionWithUser, patch config.SessionPatch) (*authdtos.SessionWithUser, error)
	Create(ctx context.Context, user *models.User, meta SessionMeta, opt SessionCreateOptions) (*authdtos.SessionWithUser, error)
	Get(ctx context.Context, tok string) (*authdtos.SessionWithUser, error)
	Update(ctx context.Context, swu *authdtos.SessionWithUser, data map[string]any) (*authdtos.SessionWithUser, error)
	Delete(ctx context.Context, tok string) error
	// DeleteByID revokes the session with the given id in every storage layout; autherr.ErrSessionNotFound
	// when no live session has that id.
	DeleteByID(ctx context.Context, sessionID string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	// List returns the live sessions of userID (from secondary storage when it is the source of truth).
	List(ctx context.Context, userID string) ([]authdtos.SessionData, error)
	Refresh(ctx context.Context, swu *authdtos.SessionWithUser) (*authdtos.SessionWithUser, error)
	RotateToken(ctx context.Context, swu *authdtos.SessionWithUser) (*authdtos.SessionWithUser, error)
	ShouldRefresh(sw *authdtos.SessionWithUser, dontRemember bool) bool
}

// ISessionManager is an alias for ISessionService.
// type ISessionManager = ISessionService

// INormalAuthServices combines normal Better-Auth services provided to plugins.
// type INormalAuthServices interface {
// 	ISessionService
// }
