package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins/pluginkit"
	socialconfig "github.com/better-go-auth/goauth/src/plugins/social/config"
	"github.com/better-go-auth/goauth/src/providers/authcrypto"
	"github.com/better-go-auth/goauth/src/providers/idgen"
)

// Cookie base names of the OAuth state (better-auth's createAuthCookie("state") / ("oauth_state")).
const (
	StateCookie      = "state"
	OAuthStateCookie = "oauth_state"
)

const (
	// stateTTL is the expiresAt stored inside the state (10 minutes).
	stateTTL = 10 * time.Minute
	// stateCookieMaxAge is the signed `state` cookie lifetime of the database strategy.
	stateCookieMaxAge = 300
	// oauthStateCookieMaxAge is the encrypted `oauth_state` cookie lifetime of the cookie strategy.
	oauthStateCookieMaxAge = 600
)

// StateLink is set when the flow links an account to a signed-in user (/link-social).
type StateLink struct {
	Email  string `json:"email"`
	UserID string `json:"userId"`
}

// StateData is better-auth's OAuth state payload.
type StateData struct {
	CallbackURL   string     `json:"callbackURL"`
	CodeVerifier  string     `json:"codeVerifier"`
	ErrorURL      string     `json:"errorURL,omitempty"`
	NewUserURL    string     `json:"newUserURL,omitempty"`
	Link          *StateLink `json:"link,omitempty"`
	ExpiresAt     int64      `json:"expiresAt"`
	RequestSignUp *bool      `json:"requestSignUp,omitempty"`
	OAuthState    string     `json:"oauthState,omitempty"`
	// AdditionalData is the sign-in's additionalData, spread into the payload like better-auth does.
	AdditionalData map[string]any `json:"-"`
}

// marshal spreads AdditionalData first so the state fields always win (better-auth's {...additionalData, ...}).
//
// Security: the reserved state keys (stateKeys) are dropped from AdditionalData before the overlay. The typed
// fields ErrorURL, NewUserURL, Link and RequestSignUp are omitempty, so without this a client key with the same
// name survived when the server left the field empty (e.g. additionalData.link on a sign-in forged the link
// target, and additionalData.errorURL skipped the trusted-origin check). better-auth writes
// {...additionalData, link: undefined, ...}, which drops those keys from the JSON too, so for legitimate
// states the payload is unchanged.
func (d *StateData) marshal() (string, error) {
	// Step 1: the additional data, without any reserved state key
	out := map[string]any{}
	for k, v := range d.AdditionalData {
		if stateKeys[k] {
			continue
		}
		out[k] = v
	}
	// Step 2: overlay the state fields (authoritative: empty omitempty fields stay absent)
	raw, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return "", err
	}
	for k, v := range fields {
		out[k] = v
	}
	// Step 3: encode the merged payload
	b, err := json.Marshal(out)
	return string(b), err
}

// stateKeys are the state fields owned by the server. Client additionalData can never set them.
var stateKeys = map[string]bool{"callbackURL": true, "codeVerifier": true, "errorURL": true, "newUserURL": true, "link": true, "expiresAt": true, "requestSignUp": true, "oauthState": true}

// parseStateData decodes and validates a payload (better-auth's stateDataSchema).
//
// Security: the typed fields are read by their exact key only. encoding/json matches object keys to struct
// fields case-insensitively, so decoding the whole payload into StateData let an additionalData key such as
// "LINK" or "ErrorURL" (not a reserved key, so kept by marshal) fill Link / ErrorURL. Keys that differ from a
// state key only by case stay in AdditionalData, like they do in better-auth.
func parseStateData(raw string) (*StateData, error) {
	// Step 1: decode the payload as a flat object
	var all map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &all); err != nil {
		return nil, err
	}
	if all == nil {
		return nil, errors.New("state: payload must be an object")
	}
	// Step 2: decode each typed field from its exact key
	var d StateData
	for key, dst := range map[string]any{
		"callbackURL":   &d.CallbackURL,
		"codeVerifier":  &d.CodeVerifier,
		"errorURL":      &d.ErrorURL,
		"newUserURL":    &d.NewUserURL,
		"link":          &d.Link,
		"expiresAt":     &d.ExpiresAt,
		"requestSignUp": &d.RequestSignUp,
		"oauthState":    &d.OAuthState,
	} {
		v, ok := all[key]
		if !ok {
			continue
		}
		if err := json.Unmarshal(v, dst); err != nil {
			return nil, err
		}
	}
	// Step 3: required fields (a JSON string for the URLs and verifier, a number for expiresAt)
	if !isJSONKind(all["callbackURL"], '"') {
		return nil, errors.New("state: callbackURL is required")
	}
	if !isJSONKind(all["codeVerifier"], '"') {
		return nil, errors.New("state: codeVerifier is required")
	}
	if v := all["expiresAt"]; len(v) == 0 || !(v[0] == '-' || (v[0] >= '0' && v[0] <= '9')) {
		return nil, errors.New("state: expiresAt is required")
	}
	// Step 4: a link must name the user to link to (an empty object is not a link flow)
	if d.Link != nil && d.Link.UserID == "" {
		return nil, errors.New("state: link.userId is required")
	}
	// Step 5: keep the additional data
	for k, v := range all {
		if stateKeys[k] {
			continue
		}
		var val any
		if err := json.Unmarshal(v, &val); err != nil {
			return nil, err
		}
		if d.AdditionalData == nil {
			d.AdditionalData = map[string]any{}
		}
		d.AdditionalData[k] = val
	}
	return &d, nil
}

// isJSONKind reports whether the raw JSON value starts with the given byte (after json.Unmarshal into a
// RawMessage there is no leading whitespace).
func isJSONKind(v json.RawMessage, first byte) bool {
	return len(v) > 0 && v[0] == first
}

// StateError is better-auth's StateError: a machine code plus the per-flow error URL when it is known.
type StateError struct {
	Code     string
	ErrorURL string
	Message  string
}

func (e *StateError) Error() string { return e.Message }

const randomAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_"

// randomString is better-auth's generateRandomString (alphabet a-z 0-9 A-Z - _; 64 symbols, so no modulo bias).
// It delegates to idgen.RandomStringFrom, the shared implementation.
func randomString(n int) string {
	return idgen.RandomStringFrom(n, randomAlphabet)
}

// stateRequest are the request fields that end up in the state.
type stateRequest struct {
	CallbackURL      string
	ErrorCallbackURL string
	NewUserURL       string
	RequestSignUp    bool
	AdditionalData   map[string]any
}

// generatedState is the result of generateState.
type generatedState struct {
	State        string
	CodeVerifier string
	Cookies      []http.Cookie
}

// generateState is better-auth's generateState + generateGenericState.
func (s *Service) generateState(ctx context.Context, link *StateLink, in stateRequest) (*generatedState, error) {
	// Step 1: the callback URL defaults to the app's base URL
	callbackURL := in.CallbackURL
	if callbackURL == "" {
		callbackURL = s.kit.Conf.BaseURL
	}
	if callbackURL == "" {
		return nil, autherr.ErrCallbackURLRequired
	}
	// Step 2: PKCE verifier, the state value and the payload
	data := &StateData{
		CallbackURL:    callbackURL,
		CodeVerifier:   randomString(128),
		ErrorURL:       in.ErrorCallbackURL,
		NewUserURL:     in.NewUserURL,
		Link:           link,
		ExpiresAt:      time.Now().Add(stateTTL).UnixMilli(),
		AdditionalData: in.AdditionalData,
	}
	if in.RequestSignUp {
		data.RequestSignUp = socialconfig.Bool(true)
	}
	state := randomString(32)
	data.OAuthState = state
	payload, err := data.marshal()
	if err != nil {
		return nil, ErrUnableToCreateVerification
	}
	out := &generatedState{State: state, CodeVerifier: data.CodeVerifier}

	// Step 3a: cookie strategy: the whole payload, encrypted, in oauth_state
	if s.cfg.Strategy() == socialconfig.StateCookie {
		enc, err := authcrypto.SymmetricEncrypt(s.kit.Conf.Secret, payload)
		if err != nil {
			return nil, ErrUnableToCreateVerification
		}
		out.Cookies = append(out.Cookies, s.kit.Cookies.Cookie(OAuthStateCookie, enc, oauthStateCookieMaxAge))
		return out, nil
	}

	// Step 3b: database strategy: a signed state cookie + a verification row keyed by the state
	out.Cookies = append(out.Cookies, s.kit.Cookies.SignedCookie(StateCookie, state, stateCookieMaxAge))
	if _, err := s.kit.Repos.UpsertVerificationValue(ctx, &models.Verification{
		Identifier: state,
		Value:      payload,
		ExpiresAt:  time.Now().Add(stateTTL).UTC(),
	}); err != nil {
		return nil, ErrUnableToCreateVerification
	}
	return out, nil
}

// parseState is better-auth's parseGenericState. It returns the cookies to set (the expired state cookie)
// along with the data, or a *StateError.
func (s *Service) parseState(ctx context.Context, state string) (*StateData, []http.Cookie, error) {
	// Step 1: the state parameter is mandatory
	if state == "" {
		return nil, nil, &StateError{Code: "state_not_found", Message: "State not found in OAuth callback"}
	}
	var (
		data    *StateData
		cookies []http.Cookie
	)
	cookieHeader := ""
	if req := s.kit.Request(ctx); req != nil {
		cookieHeader = req.Header.Get("Cookie")
	}

	if s.cfg.Strategy() == socialconfig.StateCookie {
		// Step 2a: cookie strategy: decrypt oauth_state and compare its embedded state
		enc, ok := s.kit.Cookies.ReadCookie(cookieHeader, OAuthStateCookie)
		if !ok || enc == "" {
			return nil, nil, &StateError{Code: "state_mismatch", Message: "State mismatch: auth state cookie not found"}
		}
		plain, err := authcrypto.SymmetricDecrypt(s.kit.Conf.Secret, enc)
		if err == nil {
			data, err = parseStateData(plain)
		}
		if err != nil {
			return nil, nil, &StateError{Code: "state_invalid", Message: "State invalid: Failed to decrypt or parse auth state"}
		}
		// Step 2a': re-check the redirect targets before any of them is used (even in an error redirect)
		s.untrustedStateURLs(data)
		if data.OAuthState == "" || !authcrypto.SecureEqual(data.OAuthState, state) {
			return nil, nil, &StateError{Code: "state_mismatch", ErrorURL: data.ErrorURL, Message: "State mismatch: OAuth state parameter does not match stored state"}
		}
		cookies = append(cookies, s.kit.Cookies.ExpireCookie(OAuthStateCookie))
	} else {
		// Step 2b: database strategy: load the verification row
		v, err := pluginkit.AcceptNotFound(s.kit.Repos.FindVerificationValue(ctx, state))
		if err != nil {
			// the repository error is logged with a request ID, never put in the redirect URL
			return nil, nil, &StateError{Code: "internal_server_error", Message: autherr.Internal(ctx, err).Message}
		}
		if v == nil {
			return nil, nil, &StateError{Code: "state_mismatch", Message: "State mismatch: verification not found"}
		}
		data, err = parseStateData(v.Value)
		if err != nil {
			// a schema error is not a StateError upstream, so it maps to internal_server_error
			return nil, nil, &StateError{Code: "internal_server_error", Message: autherr.Internal(ctx, err).Message}
		}
		// Step 2b': re-check the redirect targets before any of them is used (even in an error redirect)
		s.untrustedStateURLs(data)
		if data.OAuthState != "" && !authcrypto.SecureEqual(data.OAuthState, state) {
			return nil, nil, &StateError{Code: "state_mismatch", ErrorURL: data.ErrorURL, Message: "State mismatch: OAuth state parameter does not match stored state"}
		}
		// Step 3b: the signed state cookie binds the flow to the browser that started it
		if !s.cfg.SkipStateCookieCheck {
			if cv, ok := s.kit.Cookies.ReadSigned(cookieHeader, StateCookie); !ok || !authcrypto.SecureEqual(cv, state) {
				return nil, nil, &StateError{Code: "state_mismatch", ErrorURL: data.ErrorURL, Message: "State mismatch: State not persisted correctly"}
			}
		}
		// Step 4b: one-time use. The delete is atomic (it only succeeds while the row still holds the value we
		// read), so of two concurrent callbacks with the same state only one proceeds
		cookies = append(cookies, s.kit.Cookies.ExpireCookie(StateCookie))
		consumed, err := s.kit.Repos.DeleteVerificationIfValue(ctx, v.ID, v.Value)
		if err != nil {
			return nil, cookies, &StateError{Code: "internal_server_error", ErrorURL: data.ErrorURL, Message: autherr.Internal(ctx, err).Message}
		}
		if !consumed {
			return nil, cookies, &StateError{Code: "state_mismatch", ErrorURL: data.ErrorURL, Message: "State mismatch: verification already used"}
		}
	}

	// Step 5: the payload carries its own expiry
	if data.ExpiresAt < time.Now().UnixMilli() {
		return nil, cookies, &StateError{Code: "state_mismatch", ErrorURL: data.ErrorURL, Message: "Invalid state: request expired"}
	}
	return data, cookies, nil
}

// untrustedStateURLs clears every redirect target of data that is not a trusted origin (the same CheckURL the
// handlers apply when the flow starts). It is defense in depth: a state stored before the marshal fix, or a
// trusted-origins change, must never turn the callback into an open redirect. A cleared ErrorURL / NewUserURL
// falls back to the default, and a cleared CallbackURL makes the callback fail with no_callback_url.
func (s *Service) untrustedStateURLs(data *StateData) {
	// Step 1: nothing to check without a kit (unit tests building a bare Service)
	if s.kit == nil || data == nil {
		return
	}
	// Step 2: clear each untrusted target
	for _, u := range []*string{&data.CallbackURL, &data.ErrorURL, &data.NewUserURL} {
		if *u != "" && !s.kit.IsTrustedURL(*u) {
			*u = ""
		}
	}
}
