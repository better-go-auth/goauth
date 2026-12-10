package security

// Guard rejections (WWW-Authenticate challenge, goauth vs host body format, host GuardErrorWriter) and the
// API-wide rate limiter (per-IP buckets, special rules, custom rules, host routes unlimited).
//
// guarderr's options are process-wide, so the tests that configure them do not use t.Parallel and reset the
// options on cleanup.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	humaadapter "github.com/better-go-auth/goauth/src/app/adapters/huma"
	"github.com/better-go-auth/goauth/src/common/guarderr"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/providers/sec-storage/memory"
	"github.com/better-go-auth/goauth/src/tests/helpers"
	"github.com/danielgtaylor/huma/v2"
)

// registerGuardedHostRoute adds GET /host/private (outside goauth's base path), guarded by
// AuthMiddleware.Authenticate(), to the env's API.
func registerGuardedHostRoute(env *helpers.SecurityEnv) {
	huma.Register(env.API, huma.Operation{
		OperationID: "host-private",
		Method:      http.MethodGet,
		Path:        "/host/private",
		Middlewares: huma.Middlewares{env.Auth.MiddlewareInt().Authenticate()},
	}, func(context.Context, *struct{}) (*struct{ Body map[string]bool }, error) {
		return &struct{ Body map[string]bool }{Body: map[string]bool{"ok": true}}, nil
	})
}

func resetGuardErr(t *testing.T) {
	t.Helper()
	guarderr.Configure(guarderr.Options{})
	t.Cleanup(func() { guarderr.Configure(guarderr.Options{}) })
}

func TestGuardRejections_goauthAndHostRoutes(t *testing.T) {
	resetGuardErr(t)
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{})
	registerGuardedHostRoute(env)

	// Step 1: a host route behind Authenticate() answers Huma's problem+json with the challenge
	r := env.Get(t, "/host/private")
	if r.Status != 401 {
		t.Fatalf("host status = %d: %s", r.Status, r.Body)
	}
	if got := r.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Fatalf("host WWW-Authenticate = %q", got)
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("host Content-Type = %q", ct)
	}
	var problem map[string]any
	r.JSON(t, &problem)
	if problem["status"] != float64(401) {
		t.Fatalf("host body = %s", r.Body)
	}
	if _, has := problem["code"]; has {
		t.Fatalf("host body must not use better-auth's format: %s", r.Body)
	}

	// Step 2: a goauth route answers better-auth's {code, message} as application/json, with the challenge
	r = env.Get(t, "/api/auth/list-sessions")
	if r.Status != 401 {
		t.Fatalf("goauth status = %d: %s", r.Status, r.Body)
	}
	if got := r.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Fatalf("goauth WWW-Authenticate = %q", got)
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("goauth Content-Type = %q", ct)
	}
	var body map[string]any
	r.JSON(t, &body)
	if body["code"] != "UNAUTHORIZED" || body["message"] == nil {
		t.Fatalf("goauth body = %s", r.Body)
	}

	// Step 3: a bad bearer token adds error="invalid_token" on both kinds of route
	for _, path := range []string{"/host/private", "/api/auth/list-sessions"} {
		r = env.Get(t, path, map[string]string{"Authorization": "Bearer not-a-real-token"})
		if r.Status != 401 {
			t.Fatalf("%s: status = %d: %s", path, r.Status, r.Body)
		}
		if got := r.Header.Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
			t.Fatalf("%s: WWW-Authenticate = %q", path, got)
		}
	}
}

func TestGuardRejections_challengeOptions(t *testing.T) {
	resetGuardErr(t)
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.Advanced.GoAuth.Challenge = config.AuthChallenge{
			Realm:            "my-api",
			ResourceMetadata: "https://example.com/.well-known/oauth-protected-resource",
		}
	}})
	registerGuardedHostRoute(env)

	// Step 1: realm and resource_metadata from Advanced.GoAuth.Challenge show up on both route kinds
	want := `Bearer realm="my-api", resource_metadata="https://example.com/.well-known/oauth-protected-resource"`
	for _, path := range []string{"/host/private", "/api/auth/list-sessions"} {
		r := env.Get(t, path)
		if got := r.Header.Get("WWW-Authenticate"); r.Status != 401 || got != want {
			t.Fatalf("%s: %d WWW-Authenticate = %q", path, r.Status, got)
		}
	}
}

func TestGuardRejections_challengeDisabled(t *testing.T) {
	resetGuardErr(t)
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.Advanced.GoAuth.Challenge.Disable = true
	}})

	// Step 1: still a 401 {code, message}, but no WWW-Authenticate header
	r := env.Get(t, "/api/auth/list-sessions")
	if r.Status != 401 || r.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("got %d %q", r.Status, r.Header.Get("WWW-Authenticate"))
	}
}

func TestGuardRejections_hostGuardErrorWriter(t *testing.T) {
	resetGuardErr(t)
	type call struct {
		status        int
		code, message string
	}
	var calls []call
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.Advanced.GoAuth.GuardErrorWriter = func(ctx huma.Context, status int, code, message string) {
			calls = append(calls, call{status, code, message})
			ctx.SetHeader("Content-Type", "application/json")
			ctx.SetStatus(status)
			_ = json.NewEncoder(ctx.BodyWriter()).Encode(map[string]any{"custom": true, "reason": code})
		}
	}})
	registerGuardedHostRoute(env)

	// Step 1: both route kinds use the host's writer, and the challenge header is still set
	for _, path := range []string{"/host/private", "/api/auth/list-sessions"} {
		r := env.Get(t, path)
		if r.Status != 401 {
			t.Fatalf("%s: status = %d: %s", path, r.Status, r.Body)
		}
		var body map[string]any
		r.JSON(t, &body)
		if body["custom"] != true || body["reason"] != "UNAUTHORIZED" {
			t.Fatalf("%s: body = %s", path, r.Body)
		}
		if got := r.Header.Get("WWW-Authenticate"); got != "Bearer" {
			t.Fatalf("%s: WWW-Authenticate = %q", path, got)
		}
	}
	// Step 2: the writer saw the decided status and code
	if len(calls) != 2 || calls[0].status != 401 || calls[0].code != "UNAUTHORIZED" || calls[0].message == "" {
		t.Fatalf("calls = %+v", calls)
	}
}

// ---- rate limiting ----

// ipHeader is a single-address X-Forwarded-For (trusted without TrustedProxies).
func ipHeader(ip string) map[string]string { return map[string]string{"X-Forwarded-For": ip} }

func signInStatus(t *testing.T, env *helpers.SecurityEnv, ip string) *struct {
	status int
	retry  string
} {
	t.Helper()
	r := env.Post(t, "/api/auth/sign-in/email", map[string]any{"email": "nobody@example.com", "password": "Password123456!"}, ipHeader(ip))
	return &struct {
		status int
		retry  string
	}{r.Status, r.Header.Get("X-Retry-After")}
}

func TestRateLimit_signInPerIPBuckets(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.RateLimit.Enabled = true
	}})

	// Step 1: sign-in is 3 per 10s per IP; the first three are answered by the handler (not 429)
	for i := 1; i <= 3; i++ {
		if got := signInStatus(t, env, "198.51.100.1"); got.status == http.StatusTooManyRequests {
			t.Fatalf("request %d limited too early", i)
		}
	}
	// Step 2: the 4th from the same IP is refused with X-Retry-After
	r := env.Post(t, "/api/auth/sign-in/email", map[string]any{"email": "nobody@example.com", "password": "Password123456!"}, ipHeader("198.51.100.1"))
	if r.Status != http.StatusTooManyRequests {
		t.Fatalf("4th request status = %d: %s", r.Status, r.Body)
	}
	if retry := r.Header.Get("X-Retry-After"); retry == "" || retry == "0" {
		t.Fatalf("X-Retry-After = %q", retry)
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	var body map[string]string
	r.JSON(t, &body)
	if !strings.Contains(body["message"], "Too many requests") {
		t.Fatalf("body = %s", r.Body)
	}

	// Step 3: a different single-address X-Forwarded-For has its own bucket
	if got := signInStatus(t, env, "198.51.100.2"); got.status == http.StatusTooManyRequests {
		t.Fatal("second IP shares the first IP's bucket")
	}

	// Step 4: a multi-value X-Forwarded-For is not trusted, so rotating the leftmost entry does not reset the
	// limit: every such request falls back to the connection address (one shared bucket)
	limited := false
	for i := 0; i < 6; i++ {
		r := env.Post(t, "/api/auth/sign-in/email", map[string]any{"email": "nobody@example.com", "password": "Password123456!"},
			ipHeader("203.0.113."+string(rune('1'+i))+", 10.9.9.9"))
		if r.Status == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Fatal("rotating the leftmost X-Forwarded-For entry bypassed the limit")
	}
}

func TestRateLimit_disabledByDefault(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{})
	for i := 0; i < 6; i++ {
		if got := signInStatus(t, env, "198.51.100.1"); got.status == http.StatusTooManyRequests {
			t.Fatalf("request %d limited with RateLimit.Enabled=false", i+1)
		}
	}
}

func TestRateLimit_customRuleDisabledLiftsLimit(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.RateLimit.Enabled = true
		c.RateLimit.CustomRules = map[string]config.RateLimitRule{"/sign-in/email": {Disabled: true}}
	}})

	// Step 1: far beyond the special rule's 3 per 10s, nothing is refused
	for i := 1; i <= 8; i++ {
		if got := signInStatus(t, env, "198.51.100.1"); got.status == http.StatusTooManyRequests {
			t.Fatalf("request %d limited despite Disabled custom rule", i)
		}
	}
}

func TestRateLimit_customRuleAppliesToCoreRoutes(t *testing.T) {
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.RateLimit.Enabled = true
		c.RateLimit.CustomRules = map[string]config.RateLimitRule{"/list-sessions": {Window: 10 * time.Second, Max: 2}}
	}})
	registerGuardedHostRoute(env)

	// Step 1: a core (non-plugin) route is limited by its custom rule: 2 pass, the 3rd is refused
	var statuses []int
	for i := 0; i < 3; i++ {
		statuses = append(statuses, env.Get(t, "/api/auth/list-sessions", ipHeader("198.51.100.1")).Status)
	}
	if statuses[0] == 429 || statuses[1] == 429 || statuses[2] != 429 {
		t.Fatalf("statuses = %v", statuses)
	}

	// Step 2: another IP has its own bucket
	if got := env.Get(t, "/api/auth/list-sessions", ipHeader("198.51.100.2")).Status; got == 429 {
		t.Fatal("second IP limited")
	}

	// Step 3: host routes are never limited
	for i := 0; i < 10; i++ {
		if got := env.Get(t, "/host/private", ipHeader("198.51.100.1")).Status; got == 429 {
			t.Fatalf("host route limited on request %d", i+1)
		}
	}
}

func TestRateLimit_configValidation(t *testing.T) {
	// the helper fails the test when SetupGoAuth errors, so validate through config directly
	base := func() config.AuthConfig {
		return config.AuthConfig{BaseURL: "http://localhost:3000", Secret: strings.Repeat("s", 40)}
	}
	tests := []struct {
		name    string
		mutate  func(*config.AuthConfig)
		wantErr bool
	}{
		{"valid defaults", func(*config.AuthConfig) {}, false},
		{"memory storage", func(c *config.AuthConfig) { c.RateLimit.Storage = config.RateLimitStorageMemory }, false},
		{"secondary storage", func(c *config.AuthConfig) { c.RateLimit.Storage = config.RateLimitStorageSecondary }, false},
		{"unknown storage", func(c *config.AuthConfig) { c.RateLimit.Storage = "database" }, true},
		{"valid trusted proxies", func(c *config.AuthConfig) {
			c.Advanced.IPAddress.TrustedProxies = []string{"10.0.0.1", "192.168.0.0/16", "fd00::/8"}
		}, false},
		{"invalid trusted proxy IP", func(c *config.AuthConfig) { c.Advanced.IPAddress.TrustedProxies = []string{"not-an-ip"} }, true},
		{"invalid trusted proxy CIDR", func(c *config.AuthConfig) { c.Advanced.IPAddress.TrustedProxies = []string{"10.0.0.0/99"} }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(&c)
			c.SetDefaults()
			err := c.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestNewRateLimiter_storage(t *testing.T) {
	store, err := memory.NewSecondaryStorage()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		storage string
		store   bool
		wantErr bool
	}{
		{"default without store", "", false, false},
		{"default with store", "", true, false},
		{"memory without store", config.RateLimitStorageMemory, false, false},
		{"memory ignores store", config.RateLimitStorageMemory, true, false},
		{"secondary with store", config.RateLimitStorageSecondary, true, false},
		{"secondary without store is an error", config.RateLimitStorageSecondary, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var conf config.AuthConfig
			conf.RateLimit.Storage = tc.storage
			var l, err = func() (any, error) {
				if tc.store {
					return humaadapter.NewRateLimiter(conf, store)
				}
				return humaadapter.NewRateLimiter(conf, nil)
			}()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && l == nil {
				t.Fatal("nil limiter")
			}
		})
	}
}
