package humaadapter

import (
	"context"
	"net/http"

	svcint "github.com/better-go-auth/goauth/src/app/services/interfaces"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/models/dtos"
)

type getSessionInput struct {
	DisableCookieCache bool   `query:"disableCookieCache" doc:"Bypass the cookie cache (no-op until the cookie cache is implemented)"`
	DisableRefresh     bool   `query:"disableRefresh" doc:"Do not extend the session expiry"`
	Cookie             string `header:"Cookie"`
	Authorization      string `header:"Authorization"`
}

type getSessionBody struct {
	dtos.SessionWithUser
	NeedsRefresh *bool `json:"needsRefresh,omitempty"`
}

type getSessionOutput struct {
	CacheControl string        `header:"Cache-Control"`
	Pragma       string        `header:"Pragma"`
	SetCookie    []http.Cookie `header:"Set-Cookie"`
	// nil is written as JSON null, which is what better-auth returns without a session
	Body *getSessionBody
}

func (h *handler) GetSession(ctx context.Context, in *getSessionInput) (*getSessionOutput, error) {
	return h.session(ctx, in, h.Conf.Session.DeferSessionRefresh)
}

func (h *handler) PostSession(ctx context.Context, in *getSessionInput) (*getSessionOutput, error) {
	if !h.Conf.Session.DeferSessionRefresh {
		return nil, autherr.ErrMethodNotAllowedDeferSessionRequired
	}
	return h.session(ctx, in, false)
}

// session mirrors better-auth's getSession endpoint; when deferRefresh is set it reports needsRefresh instead of writing.
func (h *handler) session(ctx context.Context, in *getSessionInput, deferRefresh bool) (*getSessionOutput, error) {
	out := &getSessionOutput{CacheControl: "no-store", Pragma: "no-cache"}

	// 1. Resolve token from cookie or bearer context
	tok, ok := h.Cookies.SessionToken(in.Cookie)
	if !ok {
		if btok, bok := FromBearerContext(ctx); bok {
			tok, ok = btok, true
		}
	}
	if !ok {
		return out, nil
	}

	dontRemember := h.Cookies.DontRemember(in.Cookie)

	// 2. CookieCache fast-path: serve directly from session_data cookie if enabled and not bypassed
	//    (ReadSessionData rejects a cache whose session has already expired)
	if !in.DisableCookieCache && h.Cookies.CookieCacheEnabled() && in.Cookie != "" {
		if cached, err := h.Cookies.ReadSessionData(in.Cookie); err == nil && cached != nil {
			// Ensure cached session matches the verified token
			if cached.Session.Token == tok {
				// RefreshCache: a cache that is due for a refresh is NOT re-issued from its own payload (that
				// would extend a revoked or expired session forever); it falls through to step 3, which
				// re-validates the session against the session manager and writes a fresh session_data cookie
				if !h.Cookies.ShouldRefreshCookieCache(in.Cookie) {
					out.Body = &getSessionBody{SessionWithUser: *cached}
					return out, nil
				}
			}
		}
	}

	// 3. Database / Storage resolution via auth service
	res, err := h.Auth.GetSession(ctx, tok, svcint.GetSessionOptions{
		DisableRefresh: in.DisableRefresh,
		DeferRefresh:   deferRefresh,
		DontRemember:   dontRemember,
	})
	if err != nil {
		// a storage failure is a 5xx and keeps the cookies: the client is not signed out by an outage
		return nil, err
	}
	if res.Session == nil {
		out.SetCookie = h.Cookies.ExpireSessionCookies()
		return out, nil
	}
	body := &getSessionBody{SessionWithUser: *res.Session}
	if deferRefresh {
		body.NeedsRefresh = &res.NeedsRefresh
	}
	if res.Refreshed {
		// keep the rememberMe=false choice: a dont_remember session stays a browser-session cookie
		out.SetCookie = h.Cookies.SessionCookiesWithData(res.Session, dontRemember)
	} else if h.Cookies.CookieCacheEnabled() && !in.DisableCookieCache {
		// Populate cookie cache on getSession cache miss or update
		if cacheCk, err := h.Cookies.CreateSessionDataCookie(res.Session, dontRemember); err == nil && cacheCk != nil {
			out.SetCookie = append(out.SetCookie, *cacheCk)
		}
	}
	out.Body = body
	return out, nil
}

type listSessionsOutput struct {
	Body []dtos.SessionData
}

func (h *handler) ListSessions(ctx context.Context, _ *struct{}) (*listSessionsOutput, error) {
	list, err := h.Auth.ListSessions(ctx, current(ctx))
	if err != nil {
		return nil, err
	}
	return &listSessionsOutput{Body: list}, nil
}

type revokeSessionInput struct {
	Body struct {
		Token string `json:"token" doc:"The token of the session to revoke"`
	}
}

func (h *handler) RevokeSession(ctx context.Context, in *revokeSessionInput) (*statusOutput, error) {
	if err := h.Auth.RevokeSession(ctx, current(ctx), in.Body.Token); err != nil {
		return nil, err
	}
	return statusOK(), nil
}

func (h *handler) RevokeSessions(ctx context.Context, _ *struct{}) (*statusOutput, error) {
	if err := h.Auth.RevokeSessions(ctx, current(ctx)); err != nil {
		return nil, err
	}
	return statusOK(), nil
}

func (h *handler) RevokeOtherSessions(ctx context.Context, _ *struct{}) (*statusOutput, error) {
	if err := h.Auth.RevokeOtherSessions(ctx, current(ctx)); err != nil {
		return nil, err
	}
	return statusOK(), nil
}

type updateSessionInput struct {
	Body map[string]any
}

type updateSessionOutput struct {
	SetCookie []http.Cookie `header:"Set-Cookie"`
	Body      struct {
		Session dtos.SessionData `json:"session"`
	}
}

func (h *handler) UpdateSession(ctx context.Context, in *updateSessionInput) (*updateSessionOutput, error) {
	sw, err := h.Auth.UpdateSession(ctx, current(ctx), in.Body)
	if err != nil {
		return nil, err
	}
	out := &updateSessionOutput{SetCookie: h.sessionCookies(ctx, sw)}
	out.Body.Session = sw.Session
	return out, nil
}

// sessionCookies re-issues the session cookie for sw, keeping the request's rememberMe choice.
func (h *handler) sessionCookies(ctx context.Context, sw *dtos.SessionWithUser) []http.Cookie {
	if sw == nil {
		return nil
	}
	dontRemember := false
	if req := requestOf(ctx); req != nil {
		dontRemember = h.Cookies.DontRemember(req.Header.Get("Cookie"))
	}
	return h.Cookies.SessionCookiesWithData(sw, dontRemember)
}
