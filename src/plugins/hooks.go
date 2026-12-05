package plugins

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/providers/token"
)

// SignInEvent describes a completed credential sign-in (/sign-in/email, /sign-in/phone-number, ...)
// right after its session was created and before the response is written.
type SignInEvent struct {
	// Path is the sign-in endpoint path relative to BasePath (e.g. "/sign-in/email").
	Path string
	// Session is the session the sign-in created (and its user).
	Session *dtos.SessionWithUser
	// DontRemember is set for rememberMe=false sign-ins.
	DontRemember bool
	// Request is the incoming HTTP request (cookies of the browser), nil outside HTTP.
	Request *http.Request
}

// SignInChallenge replaces a sign-in response, like better-auth's two-factor after-hook returning
// {"twoFactorRedirect": true}. The interceptor is responsible for revoking ev.Session when it no longer applies.
type SignInChallenge struct {
	// Body is written as the JSON response body instead of {token, user}.
	Body any
	// Cookies are set instead of the session cookies.
	Cookies []http.Cookie
	// ExtraCookies are added to the normal sign-in response when Body is nil: the interceptor lets the
	// sign-in through but still sets cookies (e.g. two-factor rotating its trust_device cookie).
	ExtraCookies []http.Cookie
}

// Replaces reports whether the challenge replaces the sign-in response (a non-nil Body).
// A challenge with only ExtraCookies keeps the normal {token, user} response.
func (c *SignInChallenge) Replaces() bool { return c != nil && c.Body != nil }

// Extra returns the cookies to add to a normal sign-in response (nil-safe).
func (c *SignInChallenge) Extra() []http.Cookie {
	if c == nil || c.Body != nil {
		return nil
	}
	return c.ExtraCookies
}

// SignInInterceptor inspects a completed sign-in; returning a non-nil challenge replaces the response.
type SignInInterceptor func(ctx context.Context, ev SignInEvent) (*SignInChallenge, error)

// Paths of the core endpoints that fire UserInput hooks.
const (
	UserInputSignUpEmail = "/sign-up/email"
	UserInputUpdateUser  = "/update-user"
)

// UserInputEvent is fired by core endpoints that write user fields from a request body, before anything is
// stored. It is goauth's equivalent of a better-auth plugin "before" hook on /sign-up/email and /update-user
// combined with user.additionalFields: a plugin validates its own body fields and writes them onto the user.
//
//   - Sign-up (Path == UserInputSignUpEmail): User is the user about to be created; hooks set their fields on it.
//   - Update-user (Path == UserInputUpdateUser): Update is the pending update keyed by Go field names
//     (e.g. "Username"). Fields a hook puts there are trusted and skip update-user's field allowlist.
type UserInputEvent struct {
	// Path is the endpoint path relative to BasePath.
	Path string
	// Body is the raw JSON request body (read-only).
	Body map[string]any
	// User is the new user on sign-up (mutable); nil on update-user.
	User *models.User
	// UserID is the signed-in user on update-user; "" on sign-up.
	UserID string
	// Update is the pending update-user change set (mutable); nil on sign-up.
	Update map[string]any
	// Request is the incoming HTTP request, nil outside HTTP.
	Request *http.Request
}

// UserInputHook validates / maps request body fields; a returned error aborts the request unchanged.
type UserInputHook func(ctx context.Context, ev *UserInputEvent) error

// NewSessionEvent is fired after an endpoint succeeded and its response sets the cookie of a session that was
// created while handling that request (sign-in, sign-up, OAuth callback, magic link, ...). It mirrors
// better-auth after-hooks that inspect ctx.context.newSession and the response Set-Cookie header.
// The request still carries the cookies of the session the client had before (if any).
type NewSessionEvent struct {
	// Path is the request path relative to BasePath (e.g. "/sign-up/email").
	Path string
	// Session is the session created on this request.
	Session *dtos.SessionWithUser
	// Request is the incoming HTTP request.
	Request *http.Request
}

// NewSessionHook observes a new session; a returned error replaces the response with that error
// (the session and any rows the endpoint wrote stay, like a throwing better-auth after-hook).
type NewSessionHook func(ctx context.Context, ev NewSessionEvent) error

// ResponseEvent is the response a ResponseHook runs on, right before its status line (and with it every
// header) is written. It is goauth's form of better-auth's `hooks.after`: the hook sees the cookies and
// headers the endpoint wrote and can add its own. One core middleware runs every ResponseHook, so a hook
// covers every core and plugin route no matter in which order the plugins were initialized.
type ResponseEvent struct {
	// Path is the operation path relative to BasePath (e.g. "/sign-out", "/organization/{id}").
	Path string
	// Status is the HTTP status about to be written.
	Status int
	// Context is the request context.
	Context context.Context
	// RequestCookies is the Cookie header of the request.
	RequestCookies string
	// SetCookies are the Set-Cookie entries written so far (including ones added by earlier hooks).
	SetCookies []string
	// Headers are the other response headers written so far.
	Headers http.Header

	setHeader func(name, value string)
}

// AddSetCookie adds a Set-Cookie entry (the raw header value) to the response.
func (e *ResponseEvent) AddSetCookie(v string) {
	if v != "" {
		e.SetCookies = append(e.SetCookies, v)
	}
}

// SetHeader sets a response header.
func (e *ResponseEvent) SetHeader(name, value string) {
	if e.Headers == nil {
		e.Headers = http.Header{}
	}
	e.Headers.Set(name, value)
	if e.setHeader != nil {
		e.setHeader(name, value)
	}
}

// NewResponseEvent builds a ResponseEvent; setHeader writes a header to the real response.
// It is used by the HTTP layer that runs the hooks (and by tests).
func NewResponseEvent(ctx context.Context, path string, status int, reqCookies string, setCookies []string, headers http.Header, setHeader func(name, value string)) *ResponseEvent {
	if headers == nil {
		headers = http.Header{}
	}
	return &ResponseEvent{Path: path, Status: status, Context: ctx, RequestCookies: reqCookies,
		SetCookies: append([]string(nil), setCookies...), Headers: headers, setHeader: setHeader}
}

// ResponseHook inspects and amends a response before it is sent (it cannot fail the request).
type ResponseHook func(ev *ResponseEvent)

// HookService defines the hook lifecycle methods that a plugin or service can implement.
// A plugin can implement this interface and register it with the HookRegistry as a whole,
// instead of binding separate callbacks on init.
type HookService interface {
	BeforeUserCreate(ctx context.Context, user *models.User) error
	AfterUserCreate(ctx context.Context, user *models.User) error
	UserDeleted(ctx context.Context, userID string) error
	UserBanned(ctx context.Context, userID string, reason *string) error
	BeforeSessionCreate(ctx context.Context, session *models.Session, claims *token.CustomClaims) error
	SessionRevoked(ctx context.Context, session *models.Session) error
	ActiveOrgChanged(ctx context.Context, userID, newOrgID string) error
}

// DefaultHookService provides a default no-op implementation of HookService.
// Embed this struct in your plugin's hook service so you only need to implement the hooks you care about.
// Any hook that is not implemented simply returns nil.
type DefaultHookService struct{}

func (DefaultHookService) BeforeUserCreate(ctx context.Context, user *models.User) error {
	return nil
}

func (DefaultHookService) AfterUserCreate(ctx context.Context, user *models.User) error {
	return nil
}

func (DefaultHookService) UserDeleted(ctx context.Context, userID string) error {
	return nil
}

func (DefaultHookService) UserBanned(ctx context.Context, userID string, reason *string) error {
	return nil
}

func (DefaultHookService) BeforeSessionCreate(ctx context.Context, session *models.Session, claims *token.CustomClaims) error {
	return nil
}

func (DefaultHookService) SessionRevoked(ctx context.Context, session *models.Session) error {
	return nil
}

func (DefaultHookService) ActiveOrgChanged(ctx context.Context, userID, newOrgID string) error {
	return nil
}

// HookRegistry defines the registration and dispatch interface for auth lifecycle events.
type HookRegistry interface {
	// Register appends a HookService implementation to the registry.
	Register(service HookService)
	// Append is an alias for Register.
	Append(service HookService)

	// Subscriptions for ad-hoc individual callbacks
	// Use these for quick one-time hooks instead of implementing the full HookService interface
	// mostly useful for testing and quick integration of this library to your app
	OnBeforeUserCreate(fn func(ctx context.Context, user *models.User) error)
	OnAfterUserCreate(fn func(ctx context.Context, user *models.User) error)
	OnUserDeleted(fn func(ctx context.Context, userID string) error)
	OnUserBanned(fn func(ctx context.Context, userID string, reason *string) error)
	OnBeforeSessionCreate(fn func(ctx context.Context, session *models.Session, claims *token.CustomClaims) error)
	OnSessionRevoked(fn func(ctx context.Context, session *models.Session) error)
	OnActiveOrgChanged(fn func(ctx context.Context, userID, newOrgID string) error)
	// OnAfterSignIn registers a sign-in interceptor (e.g. the two-factor challenge).
	OnAfterSignIn(fn SignInInterceptor)
	// OnSignInComplete registers a handler that runs once a credential sign-in is complete: every
	// interceptor let it through (no two-factor challenge replaced the response). A returned error fails the
	// sign-in. The session manager uses it to apply SingleSession only to fully signed-in sessions.
	OnSignInComplete(fn func(ctx context.Context, ev SignInEvent) error)
	// OnUserInput registers a hook for user fields sent to /sign-up/email and /update-user (e.g. username).
	OnUserInput(fn UserInputHook)
	// OnNewSession registers a hook that runs when a response hands out a session created on that request
	// (e.g. the anonymous plugin linking an anonymous user to the account it signed in to).
	OnNewSession(fn NewSessionHook)
	// OnResponse registers a hook that runs right before every goauth response is sent (better-auth's
	// hooks.after), after the OnNewSession hooks (e.g. multi-session cookies, one-time-token `set-ott` header).
	OnResponse(fn ResponseHook)

	// Triggers
	TriggerBeforeUserCreate(ctx context.Context, user *models.User) error
	TriggerAfterUserCreate(ctx context.Context, user *models.User) error
	TriggerUserDeleted(ctx context.Context, userID string) error
	TriggerUserBanned(ctx context.Context, userID string, reason *string) error
	TriggerBeforeSessionCreate(ctx context.Context, session *models.Session, claims *token.CustomClaims) error
	TriggerSessionRevoked(ctx context.Context, session *models.Session) error
	TriggerActiveOrgChanged(ctx context.Context, userID, newOrgID string) error
	// TriggerAfterSignIn runs the sign-in interceptors in order; the first non-nil challenge wins.
	TriggerAfterSignIn(ctx context.Context, ev SignInEvent) (*SignInChallenge, error)
	// TriggerUserInput runs the user input hooks in order; the first error aborts.
	TriggerUserInput(ctx context.Context, ev *UserInputEvent) error
	// TriggerNewSession runs the new-session hooks in order; the first error aborts.
	TriggerNewSession(ctx context.Context, ev NewSessionEvent) error
	// HasNewSessionHooks reports whether any new-session hook is registered (lets the HTTP layer skip work).
	HasNewSessionHooks() bool
	// TriggerResponse runs the response hooks in registration order.
	TriggerResponse(ev *ResponseEvent)
	// HasResponseHooks reports whether any response hook is registered (lets the HTTP layer skip work).
	HasResponseHooks() bool

	// Verification Override allows plugins (e.g. email-otp) to suppress or replace the core default verification email.
	OverrideEmailVerification()
	SetVerificationEmailSender(fn VerificationEmailSender)
	IsEmailVerificationOverridden() bool
	VerificationEmailSender() VerificationEmailSender
}

// VerificationEmailSender defines an overridden email verification dispatcher (e.g. sending an OTP instead of a link).
type VerificationEmailSender func(ctx context.Context, user *models.User, callbackURL string) error

// DefaultHookRegistry provides thread-safe lifecycle hook registration and dispatch.
type DefaultHookRegistry struct {
	mu       sync.RWMutex
	services []HookService

	emailVerificationOverridden bool
	verificationEmailSender     VerificationEmailSender

	beforeUserCreate    []func(ctx context.Context, user *models.User) error
	afterUserCreate     []func(ctx context.Context, user *models.User) error
	userDeleted         []func(ctx context.Context, userID string) error
	userBanned          []func(ctx context.Context, userID string, reason *string) error
	beforeSessionCreate []func(ctx context.Context, session *models.Session, claims *token.CustomClaims) error
	sessionRevoked      []func(ctx context.Context, session *models.Session) error
	activeOrgChanged    []func(ctx context.Context, userID, newOrgID string) error
	afterSignIn         []SignInInterceptor
	signInComplete      []func(ctx context.Context, ev SignInEvent) error
	userInput           []UserInputHook
	newSession          []NewSessionHook
	response            []ResponseHook
}

// NewHookRegistry creates a new HookRegistry instance.
func NewHookRegistry() HookRegistry {
	return &DefaultHookRegistry{}
}

func (h *DefaultHookRegistry) OverrideEmailVerification() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.emailVerificationOverridden = true
}

func (h *DefaultHookRegistry) SetVerificationEmailSender(fn VerificationEmailSender) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.emailVerificationOverridden = true
	h.verificationEmailSender = fn
}

func (h *DefaultHookRegistry) IsEmailVerificationOverridden() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.emailVerificationOverridden
}

func (h *DefaultHookRegistry) VerificationEmailSender() VerificationEmailSender {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.verificationEmailSender
}

func (h *DefaultHookRegistry) Register(service HookService) {
	if service == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, existing := range h.services {
		if existing == service {
			return
		}
	}
	h.services = append(h.services, service)
}

func (h *DefaultHookRegistry) Append(service HookService) {
	h.Register(service)
}

func (h *DefaultHookRegistry) OnBeforeUserCreate(fn func(ctx context.Context, user *models.User) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.beforeUserCreate = append(h.beforeUserCreate, fn)
}

func (h *DefaultHookRegistry) OnAfterUserCreate(fn func(ctx context.Context, user *models.User) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.afterUserCreate = append(h.afterUserCreate, fn)
}

func (h *DefaultHookRegistry) OnUserDeleted(fn func(ctx context.Context, userID string) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.userDeleted = append(h.userDeleted, fn)
}

func (h *DefaultHookRegistry) OnUserBanned(fn func(ctx context.Context, userID string, reason *string) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.userBanned = append(h.userBanned, fn)
}

func (h *DefaultHookRegistry) OnBeforeSessionCreate(fn func(ctx context.Context, session *models.Session, claims *token.CustomClaims) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.beforeSessionCreate = append(h.beforeSessionCreate, fn)
}

func (h *DefaultHookRegistry) OnSessionRevoked(fn func(ctx context.Context, session *models.Session) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sessionRevoked = append(h.sessionRevoked, fn)
}

func (h *DefaultHookRegistry) OnActiveOrgChanged(fn func(ctx context.Context, userID, newOrgID string) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.activeOrgChanged = append(h.activeOrgChanged, fn)
}

func (h *DefaultHookRegistry) TriggerBeforeUserCreate(ctx context.Context, user *models.User) error {
	// copy the hook lists so the callbacks run without holding the lock: a callback may register hooks
	// (which needs the write lock) or trigger other hooks
	h.mu.RLock()
	services := append([]HookService(nil), h.services...)
	fns := append([]func(ctx context.Context, user *models.User) error(nil), h.beforeUserCreate...)
	h.mu.RUnlock()
	for _, s := range services {
		if err := s.BeforeUserCreate(ctx, user); err != nil {
			return err
		}
	}
	for _, fn := range fns {
		if err := fn(ctx, user); err != nil {
			return err
		}
	}
	return nil
}

func (h *DefaultHookRegistry) TriggerAfterUserCreate(ctx context.Context, user *models.User) error {
	// copy the hook lists so the callbacks run without holding the lock: a callback may register hooks
	// (which needs the write lock) or trigger other hooks
	h.mu.RLock()
	services := append([]HookService(nil), h.services...)
	fns := append([]func(ctx context.Context, user *models.User) error(nil), h.afterUserCreate...)
	h.mu.RUnlock()
	for _, s := range services {
		if err := s.AfterUserCreate(ctx, user); err != nil {
			return err
		}
	}
	for _, fn := range fns {
		if err := fn(ctx, user); err != nil {
			return err
		}
	}
	return nil
}

// TriggerUserDeleted runs every UserDeleted hook, even when an earlier one fails, and returns the
// failures joined (errors.Join). A failing plugin must not skip the cleanup of the others.
func (h *DefaultHookRegistry) TriggerUserDeleted(ctx context.Context, userID string) error {
	// copy the hook lists so the callbacks run without holding the lock: a callback may register hooks
	// (which needs the write lock) or trigger other hooks
	h.mu.RLock()
	services := append([]HookService(nil), h.services...)
	fns := append([]func(ctx context.Context, userID string) error(nil), h.userDeleted...)
	h.mu.RUnlock()
	var errs []error
	// Step 1: every HookService
	for _, s := range services {
		if err := s.UserDeleted(ctx, userID); err != nil {
			errs = append(errs, err)
		}
	}
	// Step 2: every registered callback
	for _, fn := range fns {
		if err := fn(ctx, userID); err != nil {
			errs = append(errs, err)
		}
	}
	// Step 3: nil when all succeeded
	return errors.Join(errs...)
}

func (h *DefaultHookRegistry) TriggerUserBanned(ctx context.Context, userID string, reason *string) error {
	// copy the hook lists so the callbacks run without holding the lock: a callback may register hooks
	// (which needs the write lock) or trigger other hooks
	h.mu.RLock()
	services := append([]HookService(nil), h.services...)
	fns := append([]func(ctx context.Context, userID string, reason *string) error(nil), h.userBanned...)
	h.mu.RUnlock()
	for _, s := range services {
		if err := s.UserBanned(ctx, userID, reason); err != nil {
			return err
		}
	}
	for _, fn := range fns {
		if err := fn(ctx, userID, reason); err != nil {
			return err
		}
	}
	return nil
}

func (h *DefaultHookRegistry) TriggerBeforeSessionCreate(ctx context.Context, session *models.Session, claims *token.CustomClaims) error {
	// copy the hook lists so the callbacks run without holding the lock: a callback may register hooks
	// (which needs the write lock) or trigger other hooks
	h.mu.RLock()
	services := append([]HookService(nil), h.services...)
	fns := append([]func(ctx context.Context, session *models.Session, claims *token.CustomClaims) error(nil), h.beforeSessionCreate...)
	h.mu.RUnlock()
	for _, s := range services {
		if err := s.BeforeSessionCreate(ctx, session, claims); err != nil {
			return err
		}
	}
	for _, fn := range fns {
		if err := fn(ctx, session, claims); err != nil {
			return err
		}
	}
	return nil
}

// TriggerSessionRevoked runs every SessionRevoked hook, even when an earlier one fails, and returns the
// failures joined (errors.Join). One failing plugin must not skip, e.g., the access-token blacklist.
func (h *DefaultHookRegistry) TriggerSessionRevoked(ctx context.Context, session *models.Session) error {
	// copy the hook lists so the callbacks run without holding the lock: a callback may register hooks
	// (which needs the write lock) or trigger other hooks
	h.mu.RLock()
	services := append([]HookService(nil), h.services...)
	fns := append([]func(ctx context.Context, session *models.Session) error(nil), h.sessionRevoked...)
	h.mu.RUnlock()
	var errs []error
	// Step 1: every HookService
	for _, s := range services {
		if err := s.SessionRevoked(ctx, session); err != nil {
			errs = append(errs, err)
		}
	}
	// Step 2: every registered callback
	for _, fn := range fns {
		if err := fn(ctx, session); err != nil {
			errs = append(errs, err)
		}
	}
	// Step 3: nil when all succeeded
	return errors.Join(errs...)
}

func (h *DefaultHookRegistry) TriggerActiveOrgChanged(ctx context.Context, userID, newOrgID string) error {
	// copy the hook lists so the callbacks run without holding the lock: a callback may register hooks
	// (which needs the write lock) or trigger other hooks
	h.mu.RLock()
	services := append([]HookService(nil), h.services...)
	fns := append([]func(ctx context.Context, userID, newOrgID string) error(nil), h.activeOrgChanged...)
	h.mu.RUnlock()
	for _, s := range services {
		if err := s.ActiveOrgChanged(ctx, userID, newOrgID); err != nil {
			return err
		}
	}
	for _, fn := range fns {
		if err := fn(ctx, userID, newOrgID); err != nil {
			return err
		}
	}
	return nil
}

func (h *DefaultHookRegistry) OnAfterSignIn(fn SignInInterceptor) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.afterSignIn = append(h.afterSignIn, fn)
}

func (h *DefaultHookRegistry) OnSignInComplete(fn func(ctx context.Context, ev SignInEvent) error) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.signInComplete = append(h.signInComplete, fn)
}

func (h *DefaultHookRegistry) TriggerAfterSignIn(ctx context.Context, ev SignInEvent) (*SignInChallenge, error) {
	// Step 1: copy the interceptors so they can run without holding the lock
	h.mu.RLock()
	fns := append([]SignInInterceptor(nil), h.afterSignIn...)
	done := append([]func(ctx context.Context, ev SignInEvent) error(nil), h.signInComplete...)
	h.mu.RUnlock()
	// Step 2: run them in registration order; the first challenge stops the chain
	var challenge *SignInChallenge
	for _, fn := range fns {
		ch, err := fn(ctx, ev)
		if err != nil {
			return nil, err
		}
		if ch != nil {
			challenge = ch
			break
		}
	}
	// Step 3: a challenge that replaces the response (two-factor) means the sign-in is not complete yet;
	// otherwise (no challenge, or only extra cookies such as a trusted device) it is
	if challenge.Replaces() {
		return challenge, nil
	}
	for _, fn := range done {
		if err := fn(ctx, ev); err != nil {
			return nil, err
		}
	}
	return challenge, nil
}

func (h *DefaultHookRegistry) OnUserInput(fn UserInputHook) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.userInput = append(h.userInput, fn)
}

func (h *DefaultHookRegistry) TriggerUserInput(ctx context.Context, ev *UserInputEvent) error {
	// Step 1: copy the hooks so they can run (and query repositories) without holding the lock
	h.mu.RLock()
	fns := append([]UserInputHook(nil), h.userInput...)
	h.mu.RUnlock()
	// Step 2: run them in registration order; the first error aborts the request
	for _, fn := range fns {
		if err := fn(ctx, ev); err != nil {
			return err
		}
	}
	return nil
}

func (h *DefaultHookRegistry) OnNewSession(fn NewSessionHook) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.newSession = append(h.newSession, fn)
}

func (h *DefaultHookRegistry) HasNewSessionHooks() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.newSession) > 0
}

func (h *DefaultHookRegistry) TriggerNewSession(ctx context.Context, ev NewSessionEvent) error {
	// Step 1: copy the hooks so they can run without holding the lock
	h.mu.RLock()
	fns := append([]NewSessionHook(nil), h.newSession...)
	h.mu.RUnlock()
	// Step 2: run them in registration order; the first error replaces the response
	for _, fn := range fns {
		if err := fn(ctx, ev); err != nil {
			return err
		}
	}
	return nil
}

func (h *DefaultHookRegistry) OnResponse(fn ResponseHook) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.response = append(h.response, fn)
}

func (h *DefaultHookRegistry) HasResponseHooks() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.response) > 0
}

func (h *DefaultHookRegistry) TriggerResponse(ev *ResponseEvent) {
	// Step 1: copy the hooks so they can run without holding the lock
	h.mu.RLock()
	fns := append([]ResponseHook(nil), h.response...)
	h.mu.RUnlock()
	// Step 2: run them in registration order; each sees what the previous ones added
	for _, fn := range fns {
		fn(ev)
	}
}

// IsTruthy reports whether a decoded JSON value is truthy in JavaScript terms (better-auth checks such as
// `if (body.phoneNumber)`): false, null, "", 0 and NaN are falsy; everything else is truthy.
func IsTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0 && x == x
	case int:
		return x != 0
	case int64:
		return x != 0
	default:
		return true
	}
}
