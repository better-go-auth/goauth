package services

import (
	"context"
	accesstokendtos "github.com/better-go-auth/goauth/src/plugins/access-token/dtos"
	"strings"
	"time"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	serv_interfaces "github.com/better-go-auth/goauth/src/app/services/interfaces"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/plugins"
	accesstokenconfig "github.com/better-go-auth/goauth/src/plugins/access-token/config"
	jwttoken "github.com/better-go-auth/goauth/src/plugins/access-token/jwttoken"
	interfaces1 "github.com/better-go-auth/goauth/src/plugins/access-token/services/interfaces"
	"github.com/better-go-auth/goauth/src/providers/cookies"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
	"github.com/better-go-auth/goauth/src/providers/token"
)

// sid: -> token index is owned by the access-token plugin (not the core session.Manager).
// Core only knows token -> SessionWithUser; sid lives in the JWT claim.

func sidKey(sid string) string { return "sid:" + sid }

func isTokenLike(s string) bool {
	if len(s) < 20 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 32 || c == 127 {
			return false
		}
	}
	return true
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

func (aus *SessionService) getTokenBySID(ctx context.Context, sid string) (string, bool) {
	if aus.SStore == nil || sid == "" {
		return "", false
	}
	v, ok, err := aus.SStore.Get(ctx, sidKey(sid))
	if err != nil || !ok {
		return "", false
	}
	raw, isText := asBytes(v)
	if !isText || len(raw) == 0 {
		return "", false
	}
	tok := string(raw)
	if !isTokenLike(tok) {
		return "", false
	}
	return tok, true
}

// GetBySID resolves a session by its id via the sid: -> token secondary-storage index.
// Returns (nil, nil) on miss; falls back to Mgr.Get(token) so expiry/revocation is still enforced.
func (aus *SessionService) GetBySID(ctx context.Context, sid string) (*dtos.SessionWithUser, error) {
	tok, ok := aus.getTokenBySID(ctx, sid)
	if !ok {
		return nil, nil
	}
	return aus.Mgr.Get(ctx, tok)
}

func (aus *SessionService) setSidIndex(ctx context.Context, sid, token string, expiresAt time.Time) {
	if aus.SStore == nil || sid == "" || token == "" {
		return
	}
	ttl := time.Until(expiresAt)
	if ttl <= 0 {
		return
	}
	_ = aus.SStore.Set(ctx, sidKey(sid), token, ttl)
}

func (aus *SessionService) deleteSidIndex(ctx context.Context, sid string) {
	if aus.SStore == nil || sid == "" {
		return
	}
	_ = aus.SStore.Delete(ctx, sidKey(sid))
}

// BackfillSidIndex restores sid: -> token after a DB fallback so the next request hits the cache.
// Exported for the plugin Middleware; ttl is the session's remaining lifetime.
func (aus *SessionService) BackfillSidIndex(ctx context.Context, sid, token string, ttl time.Duration) {
	if aus.SStore == nil || sid == "" || token == "" || ttl <= 0 {
		return
	}
	_ = aus.SStore.Set(ctx, sidKey(sid), token, ttl)
}

// SessionService is the legacy JWT transport on top of the shared better-auth sessions: every login is a normal
// session row, the refresh token is that session's token, and the access token is a short JWT with sid = session id.
type SessionService struct {
	SessionRepo repo_interfaces.ISessionRepo
	Users       repo_interfaces.IUserRepo
	Mgr         serv_interfaces.ISessionManager
	SConf       accesstokenconfig.SessionGoAuth
	Secret      string // Core application secret used for cookie signing/verification (never AccessSecret)
	SStore      sec_storage.SecondaryStorage
	Hooks       plugins.HookRegistry
}

var _ interfaces1.IAccessTokenSessionService = (*SessionService)(nil)

// NewSessionService builds the legacy session service; mgr is the shared session manager (goauth.GoAuth.Sessions).
func NewSessionService(
	conf accesstokenconfig.SessionGoAuth,
	repos repo_interfaces.IAuthRepos,
	mgr serv_interfaces.ISessionManager,
	sStore sec_storage.SecondaryStorage,
	hooks ...plugins.HookRegistry,
) *SessionService {
	if repos == nil || mgr == nil {
		panic("session: repositories and session manager are required")
	}
	var h plugins.HookRegistry
	if len(hooks) > 0 {
		h = hooks[0]
	}
	return &SessionService{
		SessionRepo: repos,
		Users:       repos,
		Mgr:         mgr,
		SConf:       conf,
		SStore:      sStore,
		Hooks:       h,
	}
}

// tokens signs the access JWT for s and returns it with the session token as the refresh token.
func (aus *SessionService) Tokens(s *dtos.SessionData, role string) (*accesstokendtos.AuthTokens, error) {
	claims := token.CustomClaims{
		Role:      role,
		UserID:    s.UserID,
		SessionID: s.ID,
		Type:      token.TypeAccess,
	}
	if s.ActiveOrganizationID != nil {
		claims.ActiveOrgId = *s.ActiveOrganizationID
	}
	if s.ActiveOrganizationRole != nil {
		claims.ActiveOrgRole = *s.ActiveOrganizationRole
	}
	if s.ActiveOrganizationType != nil {
		claims.ActiveOrgType = *s.ActiveOrganizationType
	}
	if s.ActiveTeamID != nil {
		claims.ActiveTeamId = *s.ActiveTeamID
	}
	access, err := jwttoken.SignWithExpiry(aus.SConf.JWT.AccessSecret, &claims, aus.SConf.JWT.AccessExpiresIn)
	if err != nil {
		return nil, err
	}
	return &accesstokendtos.AuthTokens{AccessToken: access, RefreshToken: s.Token}, nil
}

// FindByRefreshToken returns the live session behind a refresh token (the session.token itself),
// or nil (unknown, expired or revoked). Accepts both raw opaque tokens and signed session tokens (<token>.<signature>).
func (aus *SessionService) FindByRefreshToken(ctx context.Context, refreshToken string) (*models.Session, error) {
	// 1. A 3-segment token is an access token JWT, which is strictly prohibited as a refresh token
	if strings.Count(refreshToken, ".") == 2 {
		return nil, autherr.ErrInvalidToken
	}

	// 2. extract raw session token if a signed token (<token>.<signature>) was provided
	tok := refreshToken
	if strings.Contains(tok, ".") {
		// Use core application secret for cookie verification; AccessSecret is ONLY for access JWTs
		if aus.Secret != "" {
			if verified, ok := cookies.VerifyCookieValue(tok, aus.Secret); ok {
				tok = verified
			}
		}
		if dot := strings.LastIndex(tok, "."); dot > 0 {
			tok = tok[:dot]
		}
	}

	// 3. lookup live session in session manager
	sw, err := aus.Mgr.Get(ctx, tok)
	if err != nil || sw == nil {
		return nil, err
	}

	// 4. the manager's copy is the session (it works in every storage layout, including secondary
	//    storage only, where there is no session row to load)
	return SessionModelFromData(&sw.Session), nil
}

// SessionModelFromData converts the session manager's view of a session into the session model.
func SessionModelFromData(sd *dtos.SessionData) *models.Session {
	if sd == nil {
		return nil
	}
	s := &models.Session{
		Base:                   models.Base{ID: sd.ID, CreatedAt: time.Time(sd.CreatedAt), UpdatedAt: time.Time(sd.UpdatedAt)},
		Token:                  sd.Token,
		UserID:                 sd.UserID,
		ExpiresAt:              time.Time(sd.ExpiresAt),
		IPAddress:              sd.IPAddress,
		UserAgent:              sd.UserAgent,
		ImpersonatedBy:         sd.ImpersonatedBy,
		ActiveOrganizationID:   sd.ActiveOrganizationID,
		ActiveOrganizationRole: sd.ActiveOrganizationRole,
		ActiveOrganizationType: sd.ActiveOrganizationType,
		ActiveTeamID:           sd.ActiveTeamID,
		DeviceID:               sd.DeviceID,
		DeviceName:             sd.DeviceName,
		DeviceType:             sd.DeviceType,
	}
	if sd.DeviceToken != nil {
		s.DeviceToken = *sd.DeviceToken
	}
	return s
}

// ResolveSessionToken returns the token of the session with id sessionID (owned by userID, when known), or
// "" when there is none. It works in every storage layout: the sid index first (only when it still names that
// live session: rotation leaves stale entries), then ResolveSessionTokenFromStore.
func (aus *SessionService) ResolveSessionToken(ctx context.Context, sessionID, userID string) string {
	// Step 1: the sid: -> token index, if it still points at that session
	if tok, ok := aus.getTokenBySID(ctx, sessionID); ok {
		if aus.Mgr == nil {
			return tok
		}
		if sw, _ := aus.Mgr.Get(ctx, tok); sw != nil && sw.Session.ID == sessionID {
			return tok
		}
	}
	// Step 2: the stores behind the session manager
	return aus.ResolveSessionTokenFromStore(ctx, sessionID, userID)
}

// ResolveSessionTokenFromStore resolves a session id to its token without the sid index: the session row
// (DB layouts), then the user's sessions as the session manager lists them (secondary storage only).
func (aus *SessionService) ResolveSessionTokenFromStore(ctx context.Context, sessionID, userID string) string {
	// Step 1: the session row (DB layouts)
	if aus.SessionRepo != nil {
		if s, err := aus.SessionRepo.FindSessionByID(ctx, sessionID); err == nil && s != nil {
			return s.Token
		}
	}
	// Step 2: the user's sessions as the session manager sees them (secondary storage only)
	if userID != "" && aus.Mgr != nil {
		list, err := aus.Mgr.List(ctx, userID)
		if err == nil {
			for _, sd := range list {
				if sd.ID == sessionID {
					return sd.Token
				}
			}
		}
	}
	return ""
}

// RefreshTokens slides the session's expiry like better-auth (once UpdateAge has passed), rotates the refresh
// token when GoAuth.Session.JWT.RotateRefreshToken is on (default) and signs a new access token.
func (aus *SessionService) RefreshTokens(ctx context.Context, s *models.Session, role string) (*accesstokendtos.AuthTokens, error) {
	prevToken := s.Token
	swu, err := aus.Mgr.Get(ctx, s.Token)
	if err != nil {
		return nil, err
	}

	// 2. slide session expiry if UpdateAge has passed
	if swu != nil && aus.Mgr.ShouldRefresh(swu, false) {
		swu, err = aus.Mgr.Refresh(ctx, swu)
		if err != nil {
			return nil, err
		}
		if swu != nil && aus.SStore != nil {
			aus.setSidIndex(ctx, s.ID, swu.Session.Token, time.Time(swu.Session.ExpiresAt))
		}
	}
	if swu != nil && aus.SConf.JWT.RotatesRefreshToken() {
		swu, err = aus.Mgr.RotateToken(ctx, swu)
		if err != nil {
			return nil, err
		}
		if swu != nil && aus.SStore != nil {
			if prevToken != "" && prevToken != swu.Session.Token {
				aus.deleteSidIndex(ctx, s.ID)
			}
			aus.setSidIndex(ctx, s.ID, swu.Session.Token, time.Time(swu.Session.ExpiresAt))
		}
	}
	if swu == nil {
		return nil, autherr.ErrInvalidToken
	}

	// 4. issue tokens from the manager's (refreshed / rotated) session, with the session token as RefreshToken
	//    (no session-row reload: with secondary storage only there is no row)
	sessionData := swu.Session
	return aus.Tokens(&sessionData, role)
}

// BlacklistSession marks a session id as revoked in secondary storage, so access JWTs that carry it are
// rejected before they expire even when CheckRevocation is off.
func (aus *SessionService) BlacklistSession(ctx context.Context, sessionId string) error {
	if aus.SStore == nil {
		return nil
	}
	ttl := aus.SConf.JWT.AccessExpiresIn
	if ttl <= 0 {
		ttl = time.Hour
	}
	aus.deleteSidIndex(ctx, sessionId)
	return aus.SStore.Set(ctx, sec_storage.RevokedSessionPrefix+sessionId, "blacklisted", ttl)
}

// DeleteSession revokes one session by id (DB row, cached copy and its access tokens).
func (aus *SessionService) DeleteSession(ctx context.Context, sessionId string) error {
	return aus.DeleteSessionOf(ctx, sessionId, "", "")
}

// DeleteSessionOf revokes one session by id like DeleteSession; token (when the caller already has it) and
// userID (for the secondary-storage-only lookup) help resolve the session when the sid index has no entry.
func (aus *SessionService) DeleteSessionOf(ctx context.Context, sessionId, token, userID string) error {
	// Step 1: find the session's token in any storage layout
	if token == "" {
		token = aus.ResolveSessionToken(ctx, sessionId, userID)
	}
	// Step 2: revoke it through the session manager (which also fires the SessionRevoked hooks)
	if token != "" {
		if err := aus.Mgr.Delete(ctx, token); err != nil {
			return err
		}
		if aus.SStore != nil {
			aus.deleteSidIndex(ctx, sessionId)
		}
	} else if aus.Hooks != nil {
		// Step 3: nothing to delete, but still tell the plugins (they may hold state for the id)
		_ = aus.Hooks.TriggerSessionRevoked(ctx, &models.Session{Base: models.Base{ID: sessionId}})
	}
	// Step 4: blacklist the id so no access JWT carrying it is accepted again
	return aus.BlacklistSession(ctx, sessionId)
}
