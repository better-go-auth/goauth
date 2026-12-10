// Package guarderr writes the 401 / 403 responses of goauth's guard middlewares (Authenticate,
// Authorize, Resolver.Require, the org guards, RequireFreshOps).
//
// Every rejection:
//   - sets its headers before the status line, so Content-Type survives adapters whose SetStatus sends
//     the headers at once (chi, mux, flow);
//   - carries an RFC 6750 / RFC 9110 WWW-Authenticate challenge on 401, and on 403 when the request used
//     a bearer token (error="insufficient_scope");
//   - uses better-auth's {code, message} body on goauth's own routes, and the host's Huma error format
//     (huma.NewErrorWithContext, e.g. RFC 9457 problem+json) when the guard protects a host route;
//   - or is handed to the host's own writer (Options.Write) when one is configured.
//
// The options are process-wide, like goauth's Huma error override: SetupGoAuth installs them from
// Advanced.GoAuth.Challenge and Advanced.GoAuth.GuardErrorWriter.
package guarderr

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/types"
	"github.com/danielgtaylor/huma/v2"
)

// WriteFunc replaces the body of a guard rejection. The status and the WWW-Authenticate header are already
// decided (the header is set before WriteFunc runs); it must set Content-Type, call SetStatus(status) and
// write the body.
type WriteFunc func(ctx huma.Context, status int, code, message string)

// Options configure guard rejections.
type Options struct {
	// DisableChallenge leaves out the WWW-Authenticate header.
	DisableChallenge bool
	// Realm adds realm="<Realm>" to the challenge.
	Realm string
	// ResourceMetadata adds resource_metadata="<url>" to the challenge (RFC 9728 protected resource
	// metadata, what OAuth / MCP clients use to discover the authorization server).
	ResourceMetadata string
	// Write replaces the body of every guard rejection (nil: the format described in the package doc).
	Write WriteFunc
}

var current atomic.Pointer[Options]

// Configure installs the process-wide options.
func Configure(o Options) { current.Store(&o) }

func options() Options {
	if o := current.Load(); o != nil {
		return *o
	}
	return Options{}
}

// Write rejects a Huma request with e (nil: 401 UNAUTHORIZED).
func Write(ctx huma.Context, e *autherr.AuthError) {
	if e == nil {
		e = autherr.ErrUnauthorized
	}
	o := options()
	// Step 1: the challenge header goes first, before anything sends the status line
	if v := Challenge(o, e.StatusCode, ctx.Header("Authorization")); v != "" {
		ctx.SetHeader("WWW-Authenticate", v)
	}
	// Step 2: the host's own writer, when configured, decides the body
	if o.Write != nil {
		o.Write(ctx, e.StatusCode, string(e.Code), e.Message)
		return
	}
	// Step 3: host routes get the host's Huma error format
	if !types.IsGoauthOperation(ctx.Operation()) {
		writeHumaError(ctx, e)
		return
	}
	// Step 4: goauth routes keep better-auth's {code, message}
	ctx.SetHeader("Content-Type", "application/json")
	ctx.SetStatus(e.StatusCode)
	_ = json.NewEncoder(ctx.BodyWriter()).Encode(e)
}

// WriteHTTP rejects a net/http request with e (nil: 401 UNAUTHORIZED) in better-auth's {code, message}
// format, with the same challenge header as Write.
func WriteHTTP(w http.ResponseWriter, r *http.Request, e *autherr.AuthError) {
	if e == nil {
		e = autherr.ErrUnauthorized
	}
	// Step 1: challenge header (needs the request's Authorization header to pick the error parameter)
	auth := ""
	if r != nil {
		auth = r.Header.Get("Authorization")
	}
	if v := Challenge(options(), e.StatusCode, auth); v != "" {
		w.Header().Set("WWW-Authenticate", v)
	}
	// Step 2: headers before the status, then the body
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.StatusCode)
	_ = json.NewEncoder(w).Encode(e)
}

// writeHumaError writes e through huma.NewErrorWithContext, so the host's error model (and goauth's own
// when Advanced.GoAuth.OverrideHumaErrors is set) shapes the body, like huma.WriteErr does.
func writeHumaError(ctx huma.Context, e *autherr.AuthError) {
	// Step 1: build the host's error; NewError may change the status
	herr := huma.NewErrorWithContext(ctx, e.StatusCode, e.Message)
	status := herr.GetStatus()
	// Step 2: pick the content type (problem+json for Huma's default ErrorModel)
	ct := "application/json"
	if f, ok := herr.(huma.ContentTypeFilter); ok {
		ct = f.ContentType(ct)
	}
	// Step 3: headers, status, body
	ctx.SetHeader("Content-Type", ct)
	ctx.SetStatus(status)
	_ = json.NewEncoder(ctx.BodyWriter()).Encode(herr)
}

// Challenge returns the WWW-Authenticate value for a rejection with status, given the request's
// Authorization header ("" when no challenge applies).
//   - 401 without a bearer token: Bearer
//   - 401 with a bearer token: Bearer error="invalid_token" (RFC 6750 §3.1)
//   - 403 with a bearer token: Bearer error="insufficient_scope"
//   - anything else (403 for cookie sessions, 5xx, ...): no challenge
func Challenge(o Options, status int, authorization string) string {
	if o.DisableChallenge {
		return ""
	}
	// Step 1: decide the error parameter from the status and whether a bearer token was presented
	bearer := hasBearer(authorization)
	var errParam string
	switch {
	case status == http.StatusUnauthorized && bearer:
		errParam = "invalid_token"
	case status == http.StatusUnauthorized:
	case status == http.StatusForbidden && bearer:
		errParam = "insufficient_scope"
	default:
		return ""
	}
	// Step 2: assemble the auth-params in a stable order
	var params []string
	if o.Realm != "" {
		params = append(params, `realm="`+quote(o.Realm)+`"`)
	}
	if errParam != "" {
		params = append(params, `error="`+errParam+`"`)
	}
	if o.ResourceMetadata != "" {
		params = append(params, `resource_metadata="`+quote(o.ResourceMetadata)+`"`)
	}
	if len(params) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(params, ", ")
}

// hasBearer reports whether the Authorization header uses the Bearer scheme with a token.
func hasBearer(h string) bool {
	scheme, token, ok := strings.Cut(strings.TrimSpace(h), " ")
	return ok && strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(token) != ""
}

// quote escapes a quoted-string value (RFC 9110 §5.6.4).
func quote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}
