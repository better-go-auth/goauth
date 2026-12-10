package middleware

import (
	"context"
	"strings"

	"github.com/better-go-auth/goauth/src/common/consts"
	"github.com/better-go-auth/goauth/src/common/guarderr"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/models/enums"
	"github.com/better-go-auth/goauth/src/providers/token"
	"github.com/danielgtaylor/huma/v2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

//============================ Functions Used By Middlewares =============================|
//
//========================================================================================|

// SessionClaimsResolver turns a better-auth session token (opaque bearer token or the signed session cookie)
// into claims, so cookie and bearer clients pass the same middleware.
type SessionClaimsResolver interface {
	ClaimsFromSession(ctx context.Context, bearer, cookieHeader string) (*token.CustomClaims, error)
}

// AuthMiddleware handles session authentication via Better Auth cookies or session bearer tokens.
// It is unaware of access token JWTs (which are managed exclusively by the access-token plugin).
type AuthMiddleware struct {
	revocation RevocationStore       // Optional
	roles      DynamicRoleResolver   // Optional
	sessions   SessionClaimsResolver // Optional
}

// NewAuthMiddleware creates a new default session AuthMiddleware.
func NewAuthMiddleware(revocation RevocationStore, roles DynamicRoleResolver) *AuthMiddleware {
	return &AuthMiddleware{
		revocation: revocation,
		roles:      roles,
	}
}

// WithSessions enables session-token authentication for cookie and bearer clients.
func (m *AuthMiddleware) WithSessions(r SessionClaimsResolver) { m.sessions = r }

// writeAuthError rejects the request through guarderr: headers before the status, a WWW-Authenticate
// challenge, and the route's error format (better-auth's on goauth routes, the host's on host routes).
func writeAuthError(ctx huma.Context, err *autherr.AuthError) {
	guarderr.Write(ctx, err)
}

func claimsFromCtx(ctx huma.Context) (token.CustomClaims, bool) {
	v := ctx.Context().Value(consts.CtxClaims.Str())
	switch c := v.(type) {
	case token.CustomClaims:
		return c, true
	case *token.CustomClaims:
		if c != nil {
			return *c, true
		}
	}
	return token.CustomClaims{}, false
}

//============================ Actual Middlewares ================================|
//
//================================================================================|

// AuthOpt configures optional / pass-through authentication.
type AuthOpt struct {
	// RequireAuth when true requires that the request possesses valid claims, a valid session cookie,
	// or a bearer token. If neither is present or session resolution fails, it returns 401 Unauthorized.
	RequireAuth bool
}

type IAuthMiddleware interface {
	Trace(operationID string) func(huma.Context, func(huma.Context))
	Authenticate() func(huma.Context, func(huma.Context))
	AuthenticateOptional(opts ...AuthOpt) func(huma.Context, func(huma.Context))
	AuthenticateIfToken(opts ...AuthOpt) func(huma.Context, func(huma.Context))
	Authorize(operationID consts.OperationId, allowedRoles []string) func(huma.Context, func(huma.Context))
}

// bearerFromHeader returns the token of an "Authorization: Bearer <token>" header ("" for any other scheme,
// a malformed header or the placeholder values "undefined" and "null"). The scheme is matched
// case-insensitively, as RFC 7235 requires.
func bearerFromHeader(h string) string {
	parts := strings.Split(h, " ")
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "undefined" || parts[1] == "null" {
		return ""
	}
	return parts[1]
}

// Authenticate Middleware (Handles Session Cookie and Bearer Authentication).
// Unaware of access tokens; authenticates purely via session cookies or session bearer tokens.
func (m *AuthMiddleware) Authenticate() func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		// 1. Fast path: check if request was already authenticated into context by an upstream middleware
		// (e.g. access-token plugin middleware or bearer plugin)
		if claims, ok := claimsFromCtx(ctx); ok && claims.UserID != "" {
			next(ctx)
			return
		}

		// 2. Extract Bearer token if present
		bearer := bearerFromHeader(ctx.Header("Authorization"))

		// 3. Reject if no session claims resolver is set or neither bearer nor cookie header exists
		if m.sessions == nil || (bearer == "" && ctx.Header("Cookie") == "") {
			writeAuthError(ctx, autherr.ErrUnauthorized)
			return
		}

		// 4. Resolve claims from session cookie or bearer token (the session lookup itself validates expiry and active status)
		claims, err := m.sessions.ClaimsFromSession(ctx.Context(), bearer, ctx.Header("Cookie"))
		if err != nil || claims == nil {
			writeAuthError(ctx, autherr.ErrUnauthorized)
			return
		}

		// 4. Revocation check — if revocation store is configured, ensure session is not blacklisted
		if m.revocation != nil && claims.SessionID != "" {
			revoked, _ := m.revocation.IsRevoked(ctx.Context(), claims.SessionID)
			if revoked {
				writeAuthError(ctx, autherr.ErrUnauthorized)
				return
			}
		}

		// 5. Attach claims, user ID, and active org ID to context
		stdCtx := ctx.Context()
		stdCtx = context.WithValue(stdCtx, consts.CtxClaims.Str(), *claims)
		stdCtx = context.WithValue(stdCtx, consts.CTXCompany_ID.Str(), claims.ActiveOrgId)
		stdCtx = context.WithValue(stdCtx, consts.CTXUser_ID.Str(), claims.UserID)
		ctx = huma.WithContext(ctx, stdCtx)

		// 6. Continue to next middleware / route handler
		next(ctx)
	}
}

// AuthenticateOptional Middleware (Optional / Pass-Through Session Authentication).
// - Accepts an optional pointer option struct (*AuthenticateOptions) with RequireAuth.
// - If RequireAuth is true, the request must have valid claims, a cookie, or a bearer token, otherwise it returns 401.
// - If RequireAuth is false (default), it lets unauthenticated requests pass through without error.
// - If claims already exist in context (e.g. from an access token plugin or upstream middleware), it continues.
// - If a bearer token is present and is a 3-segment access token JWT, it passes through to let downstream access token middleware handle it.
// - If a session cookie or session bearer token is present, it resolves the session and populates the context.
func (m *AuthMiddleware) AuthenticateOptional(opts ...AuthOpt) func(huma.Context, func(huma.Context)) {
	var opt AuthOpt
	if len(opts) > 0 {
		opt = opts[0]
	}
	requireAuth := opt.RequireAuth

	return func(ctx huma.Context, next func(huma.Context)) {
		// 1. Check if request was already authenticated into context by an upstream middleware
		// (e.g. access-token plugin middleware or custom auth)
		if claims, ok := claimsFromCtx(ctx); ok && claims.UserID != "" {
			next(ctx)
			return
		}

		// 2. Extract Bearer token if present
		bearer := bearerFromHeader(ctx.Header("Authorization"))

		// 3. If neither bearer nor cookie header exists, or no session resolver is configured:
		// If RequireAuth is true, reject with 401 Unauthorized; otherwise let the request pass through unauthenticated.
		if m.sessions == nil || (bearer == "" && ctx.Header("Cookie") == "") {
			if requireAuth {
				writeAuthError(ctx, autherr.ErrUnauthorized)
				return
			}
			next(ctx)
			return
		}

		// 4. If the bearer token is a 3-segment access token JWT, let it pass through
		// so that downstream access token middleware can authenticate it.
		// Note: A bearer token was provided, satisfying the presence requirement.
		// Upstream middlewares (access-token) run before route middlewares and have already put the verified
		// claims in the context (step 1); reaching this point with a JWT-shaped token means nobody
		// authenticated it, so when RequireAuth is set it must not pass on its shape alone.
		if bearer != "" && strings.Count(bearer, ".") == 2 {
			if requireAuth {
				writeAuthError(ctx, autherr.ErrUnauthorized)
				return
			}
			next(ctx)
			return
		}

		// 5. Attempt to resolve claims from session cookie or bearer token
		claims, err := m.sessions.ClaimsFromSession(ctx.Context(), bearer, ctx.Header("Cookie"))
		if err != nil || claims == nil {
			// If RequireAuth is true and session resolution failed, reject with 401 Unauthorized.
			// Otherwise, let request pass through unauthenticated.
			if requireAuth {
				writeAuthError(ctx, autherr.ErrUnauthorized)
				return
			}
			next(ctx)
			return
		}

		// 6. Revocation check — if revocation store is configured, ensure session is not blacklisted
		if m.revocation != nil && claims.SessionID != "" {
			revoked, _ := m.revocation.IsRevoked(ctx.Context(), claims.SessionID)
			if revoked {
				writeAuthError(ctx, autherr.ErrUnauthorized)
				return
			}
		}

		// 7. Attach claims, user ID, and active org ID to context
		stdCtx := ctx.Context()
		stdCtx = context.WithValue(stdCtx, consts.CtxClaims.Str(), *claims)
		stdCtx = context.WithValue(stdCtx, consts.CTXCompany_ID.Str(), claims.ActiveOrgId)
		stdCtx = context.WithValue(stdCtx, consts.CTXUser_ID.Str(), claims.UserID)
		ctx = huma.WithContext(ctx, stdCtx)

		// 8. Continue to next middleware / route handler
		next(ctx)
	}
}

// AuthenticateIfToken is an alias for AuthenticateOptional.
func (m *AuthMiddleware) AuthenticateIfToken(opts ...AuthOpt) func(huma.Context, func(huma.Context)) {
	return m.AuthenticateOptional(opts...)
}

// Authorize Middleware (Static claims check OR Dynamic DB check)
// Missing claims -> 401 UNAUTHORIZED, insufficient role -> 403 FORBIDDEN.
func (m *AuthMiddleware) Authorize(operationID consts.OperationId, allowedRoles []string) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		if len(allowedRoles) == 0 {
			next(ctx)
			return
		}
		claims, ok := claimsFromCtx(ctx)
		if !ok {
			writeAuthError(ctx, autherr.ErrUnauthorized)
			return
		}

		// If dynamic DB role checking is enabled:
		if m.roles != nil {
			allowed, err := m.roles.HasPermission(ctx.Context(), claims.ActiveOrgId, claims.UserID, operationID.Str())
			if err != nil || !allowed {
				writeAuthError(ctx, autherr.ErrForbidden)
				return
			}
			next(ctx)
			return
		}
		// Fallback to static JWT Claims Role check:
		if !enums.HasRole(claims.Role, allowedRoles...) {
			writeAuthError(ctx, autherr.ErrForbidden)
			return
		}
		next(ctx)
	}
}

// Trace Middleware adds telemetry span attributes
func (m *AuthMiddleware) Trace(operationID string) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		span := trace.SpanFromContext(ctx.Context())
		if span != nil && span.IsRecording() && operationID != "" {
			span.SetAttributes(attribute.String("http.operation_id", operationID))
		}
		next(ctx)
	}
}
