package humaadapter

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"

	"github.com/better-go-auth/goauth/src/common/types"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/providers/clientip"
	"github.com/better-go-auth/goauth/src/providers/ratelimit"
	"github.com/danielgtaylor/huma/v2"
)

// RateLimit returns better-auth's rate limiter as a Huma API middleware: every goauth and plugin route
// (core sign-in/sign-up included) is limited per client IP and path when RateLimit.Enabled is set, with the
// global rule, the built-in special rules, the route's own rule (ratelimit.MetadataKey) and
// RateLimit.CustomRules. Host routes are never limited. A refused request gets 429
// {"message": "Too many requests. Please try again later."} with X-Retry-After.
func RateLimit(conf config.AuthConfig, limiter *ratelimit.Limiter) func(huma.Context, func(huma.Context)) {
	// Zero-overhead pass-through when the limiter is off
	if !conf.RateLimit.Enabled || limiter == nil {
		return func(ctx huma.Context, next func(huma.Context)) { next(ctx) }
	}
	// Step 0: precompute the rule resolver and the base path once
	custom := make(map[string]ratelimit.CustomRule, len(conf.RateLimit.CustomRules))
	for p, r := range conf.RateLimit.CustomRules {
		custom[p] = ratelimit.CustomRule{Window: r.Window, Max: r.Max, Disabled: r.Disabled}
	}
	rules := ratelimit.NewResolver(conf.RateLimit.Window, conf.RateLimit.Max, custom)
	basePath := strings.TrimRight(conf.BasePath, "/")
	ipConf := conf.Advanced.IPAddress
	proxies := clientip.ParsePrefixes(ipConf.TrustedProxies)

	return func(ctx huma.Context, next func(huma.Context)) {
		// Step 1: only goauth's own operations are limited
		op := ctx.Operation()
		if !types.IsGoauthOperation(op) {
			next(ctx)
			return
		}
		// Step 2: the path relative to BasePath, as better-auth matches its rules
		path := ctx.URL().Path
		if basePath != "" {
			if !strings.HasPrefix(path, basePath) {
				next(ctx)
				return
			}
			path = strings.TrimPrefix(path, basePath)
		}
		if path == "" {
			path = "/"
		} else if len(path) > 1 {
			path = strings.TrimRight(path, "/")
		}
		// Step 3: pick the rule; a custom rule may switch limiting off for the path
		var routeRule *ratelimit.Rule
		if r, ok := op.Metadata[ratelimit.MetadataKey].(ratelimit.Rule); ok {
			routeRule = &r
		}
		rule, limited := rules.Resolve(path, routeRule)
		if !limited {
			next(ctx)
			return
		}
		// Step 4: the client key: like better-auth, no limiting with IP tracking disabled, and one shared
		// bucket per path when no address can be determined
		if ipConf.DisableTracking {
			next(ctx)
			return
		}
		ip := ""
		if req := config.GetHTTPRequest(ctx.Context()); req != nil {
			ip = clientip.Resolve(req, clientip.Options{Headers: ipConf.Headers, TrustedProxies: proxies})
		}
		if ip == "" {
			ratelimit.WarnNoIP(slog.Warn)
			ip = "no-trusted-ip"
		} else {
			ip = clientip.RateLimitKey(ip, ipConf.IPv6Subnet)
		}
		// Step 5: count the request; refuse it once the window's budget is spent
		if ok, retry := limiter.Allow(ctx.Context(), ip+"|"+path, rule); !ok {
			WriteRateLimited(ctx, retry)
			return
		}
		next(ctx)
	}
}

// WriteRateLimited answers better-auth's 429 with X-Retry-After (headers before the status).
func WriteRateLimited(ctx huma.Context, retry int) {
	ctx.SetHeader("X-Retry-After", ratelimit.RetryAfterHeader(retry))
	ctx.SetHeader("Content-Type", "application/json")
	ctx.SetStatus(http.StatusTooManyRequests)
	_, _ = ctx.BodyWriter().Write([]byte(`{"message":"Too many requests. Please try again later."}`))
}

// errSecondaryRequired reports RateLimit.Storage "secondary-storage" without GoAuthOptions.SecondaryStorage.
var errSecondaryRequired = errors.New(`goauth: RateLimit.Storage is "secondary-storage" but no SecondaryStorage is configured`)

// NewRateLimiter builds the limiter of RateLimit.Storage: secondary storage when configured (or required),
// process memory otherwise. "secondary-storage" without a store is an error.
func NewRateLimiter(conf config.AuthConfig, store sec_storage.SecondaryStorage) (*ratelimit.Limiter, error) {
	switch conf.RateLimit.Storage {
	case config.RateLimitStorageMemory:
		store = nil
	case config.RateLimitStorageSecondary:
		if store == nil {
			return nil, errSecondaryRequired
		}
	}
	return ratelimit.New(store).WithFailOpen(conf.RateLimit.FailOpen), nil
}
