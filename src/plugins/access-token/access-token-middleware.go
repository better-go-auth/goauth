package accesstoken

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	humaadapter "github.com/better-go-auth/goauth/src/app/adapters/huma"
	constant "github.com/better-go-auth/goauth/src/common/consts"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models/dtos"
	jwttoken "github.com/better-go-auth/goauth/src/plugins/access-token/jwttoken"
	"github.com/better-go-auth/goauth/src/providers/cookies"
	"github.com/better-go-auth/goauth/src/providers/idgen"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
	"github.com/better-go-auth/goauth/src/providers/token"
	"github.com/danielgtaylor/huma/v2"
)

func (p *Plugin) buildMiddleware(authCfg config.AuthConfig) func(ctx huma.Context, next func(huma.Context)) {
	cm := cookies.New(authCfg)
	cookieName := cm.Name(cookies.CookieSessionToken)
	accessSecret := p.accessSecretFor(authCfg)
	bearerOnlySet := config.OperationSet(p.config.RequireBearerTokenOps)
	rejectBlocked := p.config.RejectBlockedAccessTokens

	return func(ctx huma.Context, next func(huma.Context)) {
		authHeader := ctx.Header("Authorization")
		if authHeader == "" {
			authHeader = ctx.Header("authorization")
		}

		var refreshedTokenCtx huma.Context
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			raw := strings.TrimSpace(authHeader[7:])
			// if the raw is a jwt token verify and attach the session with the request
			if raw != "" && strings.Count(raw, ".") == 2 {
				// 0. Skip or reject Access JWTs on operations configured to require a stateful session / bearer token
				if len(bearerOnlySet) > 0 {
					if op := ctx.Operation(); op != nil && bearerOnlySet[op.OperationID] {
						if rejectBlocked {
							ctx.SetStatus(http.StatusUnauthorized)
							ctx.SetHeader("Content-Type", "application/json")
							_ = json.NewEncoder(ctx.BodyWriter()).Encode(map[string]any{
								"code":    "UNAUTHORIZED",
								"message": "access token not allowed for this operation",
							})
							return
						}
						next(ctx)
						return
					}
				}
				// 1. Verify access JWT, then the revocation check + live session lookup (cache fast-path with DB
				//    fallback). validateAccessClaims is shared with HTTPMiddleware so both apply the same rules.
				if v, ok := p.validateAccessClaims(ctx.Context(), raw, accessSecret, true); ok {
					claims, sessWithUsr, tok := v.Claims, v.Session, v.Token
					// Snapshot the org/role/type/team claims from the incoming JWT BEFORE Layer 1 syncs them
					// from the live session, so Layer 2 can later detect if the JWT is out of date.
					tokenOrgID := v.TokenOrgID
					tokenOrgRole := v.TokenOrgRole
					tokenOrgType := v.TokenOrgType
					tokenTeamID := v.TokenTeamID

					// 2. put the session user in the context
					{
						// Attach to context
						stdCtx := ctx.Context()
						stdCtx = humaadapter.WithSession(stdCtx, sessWithUsr)
						stdCtx = humaadapter.WithBearerToken(stdCtx, tok)
						stdCtx = context.WithValue(stdCtx, constant.CtxClaims.Str(), *claims)
						stdCtx = context.WithValue(stdCtx, constant.CTXUser_ID.Str(), claims.UserID)
						if claims.ActiveOrgId != "" {
							stdCtx = context.WithValue(stdCtx, constant.CTXCompany_ID.Str(), claims.ActiveOrgId)
						}
						ctx = huma.WithContext(ctx, stdCtx)
						// add token from the session to cookie
						if idgen.IsToken(tok) {
							signedCookieVal := cm.Signed(tok)
							if r, _ := safeHumagoUnwrap(ctx); r != nil {
								injectCookieHeader(r, cookieName, signedCookieVal)
							}
						}

						// Layer 2 fix: Wrap huma.Context so onBeforeWrite runs right after the handler finishes
						// (before SetStatus/BodyWriter flushes HTTP headers). By comparing the live session's
						// org/role/team against the incoming JWT snapshot, any route that mutates them (e.g.
						// SetActiveOrganization / SetActiveTeam) automatically returns a fresh set-auth-token.
						if p.sessionSvc != nil {
							sessionID := claims.SessionID
							innerCtx := ctx
							wrapped := &accessTokenContextWrapper{
								inner: innerCtx,
								onBeforeWrite: func() {
									// 1. Re-fetch the live session from cache/DB after the handler ran
									latest, _ := p.resolveLiveSessionByID(innerCtx.Context(), sessionID, claims.UserID, false)
									if latest == nil {
										return
									}
									// 2. Diff live session state against the incoming JWT's org/role/type/team snapshot
									curOrgID := derefStr(latest.Session.ActiveOrganizationID)
									curOrgRole := derefStr(latest.Session.ActiveOrganizationRole)
									curOrgType := derefStr(latest.Session.ActiveOrganizationType)
									curTeamID := derefStr(latest.Session.ActiveTeamID)
									if curOrgID == tokenOrgID && curOrgRole == tokenOrgRole && curOrgType == tokenOrgType && curTeamID == tokenTeamID {
										return
									}
									// 3. Mint a new Access JWT reflecting the updated session claims
									tokens, tokErr := p.sessionSvc.Tokens(&latest.Session, latest.User.Role)
									if tokErr != nil || tokens == nil || tokens.AccessToken == "" {
										return
									}
									// 4. Write set-auth-token (and expose it for CORS) on both Huma context and ResponseWriter
									innerCtx.SetHeader("set-auth-token", tokens.AccessToken)
									curExp := innerCtx.Header("Access-Control-Expose-Headers")
									innerCtx.SetHeader("Access-Control-Expose-Headers", appendExposedHeader(curExp, "set-auth-token"))
									if _, hw := safeHumagoUnwrap(innerCtx); hw != nil {
										hw.Header().Set("set-auth-token", tokens.AccessToken)
										hwExp := hw.Header().Get("Access-Control-Expose-Headers")
										hw.Header().Set("Access-Control-Expose-Headers", appendExposedHeader(hwExp, "set-auth-token"))
									}
								},
							}
							refreshedTokenCtx = wrapped
						}
					}
				}
			}
		}

		if refreshedTokenCtx != nil {
			next(refreshedTokenCtx)
			if w, ok := refreshedTokenCtx.(*accessTokenContextWrapper); ok {
				w.flush()
			}
			return
		}
		next(ctx)
	}
}

// accessVerdict is the result of validateAccessClaims for an accepted access JWT.
type accessVerdict struct {
	// Claims are the JWT claims, with the org/role/type/team synced from the live session.
	Claims *token.CustomClaims
	// Session is the live session (and user) the JWT's sid names.
	Session *dtos.SessionWithUser
	// Token is that session's token.
	Token string
	// TokenOrgID .. TokenTeamID are the org/role/type/team the JWT itself carried, before the sync.
	TokenOrgID, TokenOrgRole, TokenOrgType, TokenTeamID string
}

// validateAccessClaims is the single access-JWT check shared by the Huma middleware (buildMiddleware) and
// HTTPMiddleware, so the two can never disagree: a JWT is accepted only when
//   - it is a well-formed 3-segment JWT with a valid signature and expiry, and names a session (sid);
//   - that session is not blacklisted (signed out / revoked) and still exists and is unexpired
//     (resolveLiveSessionByID: sid cache fast path, then the session manager in every storage layout);
//   - the session belongs to the JWT's user.
//
// It returns ok=false for every other input.
func (p *Plugin) validateAccessClaims(ctx context.Context, raw, accessSecret string, populateCache bool) (*accessVerdict, bool) {
	// Step 1: only a 3-segment token can be an access JWT
	if raw == "" || strings.Count(raw, ".") != 2 {
		return nil, false
	}
	// Step 2: signature, expiry and the session id claim
	claims, err := jwttoken.ValidateAccessToken(raw, accessSecret)
	if err != nil || claims == nil || claims.SessionID == "" {
		return nil, false
	}
	v := &accessVerdict{
		Claims:       claims,
		TokenOrgID:   claims.ActiveOrgId,
		TokenOrgRole: claims.ActiveOrgRole,
		TokenOrgType: claims.ActiveOrgType,
		TokenTeamID:  claims.ActiveTeamId,
	}
	// Step 3: Revocation check + live session lookup (cache fast-path with DB fallback)
	sessWithUsr, sessToken := p.resolveLiveSessionByID(ctx, claims.SessionID, claims.UserID, populateCache)
	if sessWithUsr == nil {
		return nil, false
	}
	// Step 4: the session must belong to the JWT's user
	if claims.UserID != "" && sessWithUsr.User.ID != "" && claims.UserID != sessWithUsr.User.ID {
		return nil, false
	}
	tok := sessToken
	if tok == "" {
		tok = sessWithUsr.Session.Token
	}
	v.Session, v.Token = sessWithUsr, tok
	// Step 5: Layer 1 fix: Sync JWT claims with live session active org/role/team
	// so subsequent requests with an older JWT immediately reflect session state.
	syncClaimsFromSession(claims, &sessWithUsr.Session)
	return v, true
}

// resolveLiveSessionByID after a jwt token is verified, gets the token by session.id and checks if it is revoked.
// userID (the JWT's user, may be "") lets it find the session with secondary storage only, where there is no
// session row. Liveness is always decided by the session manager, so expiry, revocation and
// PreserveSessionInDatabase behave exactly as for cookie sessions in every storage layout.
func (p *Plugin) resolveLiveSessionByID(ctx context.Context, sessionID, userID string, populateCache bool) (*dtos.SessionWithUser, string) {
	// Step 1: Reject blacklisted sessions
	if p.secStorage != nil {
		if _, exists, _ := p.secStorage.Get(ctx, sec_storage.RevokedSessionPrefix+sessionID); exists {
			return nil, ""
		}
	}
	// Step 2: Fast-path via sid: -> token cache index
	if p.sessionSvc != nil {
		if cached, _ := p.sessionSvc.GetBySID(ctx, sessionID); cached != nil {
			return cached, cached.Session.Token
		}
	}
	// Step 3: without a session manager (standalone use) only the DB row can answer
	if p.sessionMgr == nil || p.sessionSvc == nil {
		return p.resolveFromDBRow(ctx, sessionID, populateCache)
	}
	// Step 4: resolve the session id to its token (session row, or the user's active sessions with
	//         secondary storage only)
	tok := p.sessionSvc.ResolveSessionTokenFromStore(ctx, sessionID, userID)
	if tok == "" {
		return nil, ""
	}
	// Step 5: the session manager decides whether the session is live
	sessWithUsr, err := p.sessionMgr.Get(ctx, tok)
	if err != nil || sessWithUsr == nil || sessWithUsr.Session.ID != sessionID {
		return nil, ""
	}
	// Step 6: backfill the sid index so the next request takes the fast path
	if populateCache {
		if ttl := time.Until(time.Time(sessWithUsr.Session.ExpiresAt)); ttl > 0 {
			p.sessionSvc.BackfillSidIndex(ctx, sessionID, tok, ttl)
		}
	}
	return sessWithUsr, tok
}

// resolveFromDBRow is the session-row lookup used when no session manager is wired.
func (p *Plugin) resolveFromDBRow(ctx context.Context, sessionID string, populateCache bool) (*dtos.SessionWithUser, string) {
	// Step 1: the row must exist and be unexpired
	if p.repos == nil {
		return nil, ""
	}
	sess, err := p.repos.FindSessionByID(ctx, sessionID)
	if err != nil || sess == nil || !sess.ExpiresAt.After(time.Now()) {
		return nil, ""
	}
	// Step 2: with its user
	u, err := p.repos.FindUserByID(ctx, sess.UserID)
	if err != nil || u == nil {
		return nil, ""
	}
	sessWithUsr := &dtos.SessionWithUser{Session: dtos.SessionFromModel(sess), User: dtos.UserFromModel(u)}
	// Step 3: backfill the sid index
	if populateCache && p.secStorage != nil {
		if ttl := time.Until(sess.ExpiresAt); ttl > 0 {
			_ = p.secStorage.Set(ctx, SidPrefix+sess.ID, sess.Token, ttl)
		}
	}
	return sessWithUsr, sess.Token
}

func syncClaimsFromSession(claims *token.CustomClaims, sess *dtos.SessionData) {
	if claims == nil || sess == nil {
		return
	}
	claims.ActiveOrgId = derefStr(sess.ActiveOrganizationID)
	claims.ActiveOrgRole = derefStr(sess.ActiveOrganizationRole)
	claims.ActiveOrgType = derefStr(sess.ActiveOrganizationType)
	claims.ActiveTeamId = derefStr(sess.ActiveTeamID)
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
