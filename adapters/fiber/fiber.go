package fiberadapter

import (
	"strings"

	"github.com/better-go-auth/goauth/adapters"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humafiber"
	fiber "github.com/gofiber/fiber/v2"
)

// New initializes a Huma API instance using a Fiber v2 application.
func New(app *fiber.App, opts ...adapters.Option) huma.API {
	// 1. Build the huma.Config from the provided options (docs, OpenAPI, title, renderer)
	cfg := adapters.BuildConfig(opts...)

	// 2. Wrap the Fiber app using humafiber adapter
	api := humafiber.NewV2(app, cfg)

	// 3. Keep every Set-Cookie header separate (Fiber's Append folds them into one comma-joined header)
	api.UseMiddleware(separateSetCookie)
	return api
}

// NewWithGroup initializes a Huma API instance scoped to a Fiber v2 router group.
func NewWithGroup(app *fiber.App, g fiber.Router, opts ...adapters.Option) huma.API {
	// 1. Build the huma.Config from the provided options
	cfg := adapters.BuildConfig(opts...)

	// 2. Wrap the Fiber router group using humafiber adapter
	api := humafiber.NewV2WithGroup(app, g, cfg)

	// 3. Keep every Set-Cookie header separate
	api.UseMiddleware(separateSetCookie)
	return api
}

// separateSetCookie is the outermost API middleware: it replaces AppendHeader for "Set-Cookie" so each cookie
// becomes its own header line. humafiber's AppendHeader calls Ctx.Append, which joins repeated values with
// ", " and so produces one invalid Set-Cookie header when a response sets several cookies (sign-out,
// rememberMe=false, cookie cache, impersonation...).
func separateSetCookie(ctx huma.Context, next func(huma.Context)) {
	next(&setCookieContext{hctx: ctx, fc: humafiber.UnwrapV2(ctx)})
}

// hctx names the embedded huma.Context differently from its Context() method.
type hctx = huma.Context

// setCookieContext wraps a huma.Context so Set-Cookie values are added as separate response headers.
type setCookieContext struct {
	hctx
	fc *fiber.Ctx
}

// Unwrap lets humafiber.UnwrapV2 find the underlying Fiber context through this wrapper.
func (c *setCookieContext) Unwrap() huma.Context { return c.hctx }

// AppendHeader adds a Set-Cookie value as its own header line and delegates every other header.
func (c *setCookieContext) AppendHeader(name, value string) {
	if strings.EqualFold(name, "Set-Cookie") {
		c.fc.Response().Header.Add("Set-Cookie", value)
		return
	}
	c.hctx.AppendHeader(name, value)
}
