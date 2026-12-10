package humaadapter

import (
	"context"
	"encoding/json"

	serv_interfaces "github.com/better-go-auth/goauth/src/app/services/interfaces"
	sessionsvc "github.com/better-go-auth/goauth/src/app/services/session"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/guarderr"
	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/providers/cookies"
	"github.com/danielgtaylor/huma/v2"
)

type ctxKey struct{}

// WithSession stores the resolved session in ctx.
func WithSession(ctx context.Context, sw *dtos.SessionWithUser) context.Context {
	return context.WithValue(ctx, ctxKey{}, sw)
}

// FromContext returns the session put in ctx by a Resolver middleware.
func FromContext(ctx context.Context) (*dtos.SessionWithUser, bool) {
	sw, ok := ctx.Value(ctxKey{}).(*dtos.SessionWithUser)
	return sw, ok && sw != nil
}

type bearerCtxKey struct{}

// WithBearerToken stores the resolved raw bearer session token in ctx.
func WithBearerToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, bearerCtxKey{}, token)
}

// FromBearerContext returns the bearer token stored in ctx, if any.
func FromBearerContext(ctx context.Context) (string, bool) {
	tok, ok := ctx.Value(bearerCtxKey{}).(string)
	return tok, ok && tok != ""
}

// Resolver turns the signed session cookie or bearer token into a session for Huma operations.
type Resolver struct {
	mgr     serv_interfaces.ISessionManager
	cookies *cookies.Manager
}

// NewResolver builds a resolver over any session manager (the concrete *session.Manager or a wrapper).
// A nil manager, including a nil *session.Manager inside the interface, means "no sessions": Resolve
// answers nil instead of panicking.
func NewResolver(mgr serv_interfaces.ISessionManager, cm *cookies.Manager) *Resolver {
	if m, ok := mgr.(*sessionsvc.Manager); ok && m == nil {
		mgr = nil
	}
	return &Resolver{mgr: mgr, cookies: cm}
}

// Resolve returns the session for a Cookie header or bearer context, or nil when there is none.
func (r *Resolver) Resolve(ctx context.Context, cookieHeader string) (*dtos.SessionWithUser, error) {
	// 1. Return session if already attached to context
	if sw, ok := FromContext(ctx); ok && sw != nil {
		return sw, nil
	}

	// 2. Extract verified session token from cookie or bearer context
	tok, ok := r.cookies.SessionToken(cookieHeader)
	if !ok {
		if btok, bok := FromBearerContext(ctx); bok {
			tok, ok = btok, true
		}
	}
	if !ok {
		return nil, nil
	}

	// 3. Fast-path: check CookieCache for session_data (zero DB hit)
	if r.cookies.CookieCacheEnabled() && cookieHeader != "" {
		if cached, err := r.cookies.ReadSessionData(cookieHeader); err == nil && cached != nil {
			// Integrity check: cached session's token must match verified token
			if cached.Session.Token == tok {
				return cached, nil
			}
		}
	}

	// 4. Fallback to database/session manager lookup
	if r.mgr == nil {
		return nil, nil
	}
	return r.mgr.Get(ctx, tok)
}

// Optional attaches the session to the context when present.
func (r *Resolver) Optional() func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		sw, err := r.Resolve(ctx.Context(), ctx.Header("Cookie"))
		if err != nil {
			writeError(ctx, autherr.ErrFailedToGetSession)
			return
		}
		if sw != nil {
			ctx = huma.WithContext(ctx, WithSession(ctx.Context(), sw))
		}
		next(ctx)
	}
}

// Require rejects requests without a valid session with 401 UNAUTHORIZED.
func (r *Resolver) Require() func(huma.Context, func(huma.Context)) {
	return r.require(false)
}

// RequireFresh additionally rejects sessions older than FreshAge with 403 SESSION_NOT_FRESH.
func (r *Resolver) RequireFresh() func(huma.Context, func(huma.Context)) {
	return r.require(true)
}

func (r *Resolver) require(fresh bool) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		sw, err := r.Resolve(ctx.Context(), ctx.Header("Cookie"))
		if err != nil {
			writeError(ctx, autherr.ErrFailedToGetSession)
			return
		}
		// guard rejections go through guarderr: WWW-Authenticate challenge and the route's error format
		if sw == nil {
			guarderr.Write(ctx, autherr.ErrUnauthorized)
			return
		}
		if fresh && !r.isFresh(sw) {
			guarderr.Write(ctx, autherr.ErrSessionNotFresh)
			return
		}
		next(huma.WithContext(ctx, WithSession(ctx.Context(), sw)))
	}
}

// WriteError writes a better-auth {code, message} error from a middleware.
func WriteError(ctx huma.Context, e *autherr.AuthError) { writeError(ctx, e) }

// isFresh asks the manager whether the session is within FreshAge. A manager that cannot answer (a wrapper
// without IsFresh) fails closed: the session counts as not fresh.
func (r *Resolver) isFresh(sw *dtos.SessionWithUser) bool {
	if f, ok := r.mgr.(interface {
		IsFresh(*dtos.SessionWithUser) bool
	}); ok {
		return f.IsFresh(sw)
	}
	return false
}

// Manager returns the concrete session manager behind the resolver (nil when it is another implementation).
func (r *Resolver) Manager() *sessionsvc.Manager {
	m, _ := r.mgr.(*sessionsvc.Manager)
	return m
}

func writeError(ctx huma.Context, e *autherr.AuthError) {
	ctx.SetHeader("Content-Type", "application/json")
	ctx.SetStatus(e.StatusCode)
	_ = json.NewEncoder(ctx.BodyWriter()).Encode(e)
}
