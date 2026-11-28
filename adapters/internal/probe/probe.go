// Package probe is a tiny goauth plugin used by the adapter tests: one POST route that registers no origin
// check of its own (so only goauth's global security middleware can protect it), one route that sets two
// cookies, and a response hook that stamps every goauth response.
package probe

import (
	"context"
	"net/http"

	"github.com/better-go-auth/goauth/src/models/migration"
	plugin "github.com/better-go-auth/goauth/src/plugins"
	"github.com/danielgtaylor/huma/v2"
)

// HookHeader is the header the response hook adds to every goauth response.
const HookHeader = "X-Probe-Hook"

// Plugin is the probe plugin.
type Plugin struct{}

var _ plugin.Plugin = (*Plugin)(nil)

func (Plugin) ID() string                       { return "adapter-probe" }
func (Plugin) Migrator() migration.IMigrator    { return nil }
func (Plugin) Services() map[string]any         { return nil }
func (Plugin) Routes() []plugin.RouteDescriptor { return nil }

type cookiesOut struct {
	SetCookie []http.Cookie `header:"Set-Cookie"`
	Body      struct {
		OK bool `json:"ok"`
	}
}

// Init registers the routes and the response hook.
func (Plugin) Init(ictx *plugin.InitContext) error {
	// Step 1: POST /api/auth/probe/mutate: protected only by the global origin check
	huma.Register(ictx.Api, huma.Operation{OperationID: "probeMutate", Method: http.MethodPost, Path: "/api/auth/probe/mutate"},
		func(context.Context, *struct{}) (*cookiesOut, error) {
			out := &cookiesOut{}
			out.Body.OK = true
			return out, nil
		})
	// Step 2: GET /api/auth/probe/cookies sets two cookies
	huma.Register(ictx.Api, huma.Operation{OperationID: "probeCookies", Method: http.MethodGet, Path: "/api/auth/probe/cookies"},
		func(context.Context, *struct{}) (*cookiesOut, error) {
			out := &cookiesOut{SetCookie: []http.Cookie{
				{Name: "probe_a", Value: "1", Path: "/", HttpOnly: true},
				{Name: "probe_b", Value: "2", Path: "/", HttpOnly: true},
			}}
			out.Body.OK = true
			return out, nil
		})
	// Step 3: the response hook
	ictx.Hooks.OnResponse(func(ev *plugin.ResponseEvent) { ev.SetHeader(HookHeader, "1") })
	return nil
}
