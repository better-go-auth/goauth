package config

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"github.com/better-go-auth/goauth/src/common/naming"
	"net/http"
	"time"

	"github.com/better-go-auth/goauth/src/common/consts"
)

type AuthConfig struct {
	AppName string
	// BaseURL is the public origin of the auth server (e.g. https://example.com).
	/**
	 * Base URL for the Better Auth. This is typically the
	 * root URL where your application server is hosted.
	 *
	 * Can be configured as:
	 * - A static string: `"https://myapp.com"`
	 * - A dynamic config with allowed hosts for multi-domain deployments
	 *
	 * If not explicitly set, the system will check environment variables:
	 * `BETTER_AUTH_URL`, `NEXT_PUBLIC_BETTER_AUTH_URL`, etc.
	 *
	 * @example
	 * ```ts
	 * // Static URL
	 * baseURL: "https://myapp.com"
	 *
	 * // Dynamic with allowed hosts (for Vercel, multi-domain, etc.)
	 * baseURL: {
	 *   allowedHosts: ["myapp.com", "*.vercel.app", "preview-*.myapp.com"],
	 *   fallback: "https://myapp.com"
	 * }
	 * ```
	 */
	BaseURL string
	// BasePath is the base mount path for Better Auth routes (default: "/api/auth").
	/**
	 * Base path for the Better Auth. This is typically
	 * the path where the
	 * Better Auth routes are mounted.
	 *
	 * @default "/api/auth"
	 */
	BasePath string // usualy /api/auth
	// Secret signs cookies and tokens; defaults to $BETTER_AUTH_SECRET.
	Secret         string
	TrustedOrigins []string
	// DisabledPaths lists endpoint paths (relative to BasePath) that are not mounted.
	DisabledPaths []string
	// DisabledOps lists operation IDs that are disabled (skipped during core route registration
	// and blocked with 404 Not Found on plugin routes).
	DisabledOps []consts.OperationId
	Advanced    Advanced

	cachedSecure       *bool
	cachedCookieDomain string
	cachedDomainOnce   bool

	EmailAndPassword  EmailAndPassword
	EmailVerification EmailVerification
	Session           Session
	User              UserOptions
	Account           AccountOptions
	Verification      VerificationOptions
	RateLimit         RateLimitOptions
	Security          SecurityConfig

	GoAuth GoAuthConfig
}

// VerificationOptions mirrors better-auth's `verification` options.
type VerificationOptions struct {
	DisableCleanup bool
}

// RateLimitOptions mirrors better-auth's `rateLimit` options.
//
// Enabled stays false unless set; it is not switched on automatically for https BaseURLs or in production
// (better-auth's default), because a bool can't tell "unset" from an explicit false and flipping it would
// change existing deployments. Validate logs a warning once when it is off with an https BaseURL or a
// production environment. The OTP, phone and two-factor flows bound guesses with their own attempt
// counters regardless; enable the limiter in production for request-rate protection on top.
type RateLimitOptions struct {
	Enabled bool
	// Window and Max are the global rule (default 10s / 100, better-auth's). Sign-in, sign-up, change-password
	// and change-email get 3 per 10s, and the endpoints that send email 3 per minute, unless a plugin route
	// or CustomRules says otherwise.
	Window time.Duration
	Max    int
	// Storage selects where counters live: "" (secondary storage when configured, else memory),
	// RateLimitStorageMemory or RateLimitStorageSecondary. Memory counters are per process; run several
	// instances with secondary storage (e.g. Redis). better-auth's "database" storage is not supported.
	Storage string
	// CustomRules overrides the rule per path relative to BasePath ("/sign-in/email"; "*" matches within one
	// segment, "**" across segments), like better-auth's customRules. Disabled turns limiting off for it.
	CustomRules map[string]RateLimitRule
	// FailOpen lets requests through when the rate-limit store (secondary storage) fails. The default
	// (false) refuses them with 429, so a storage outage can't silently disable brute-force protection.
	// Both log the error. goauth-only.
	FailOpen bool
}

// RateLimitRule is one entry of RateLimitOptions.CustomRules.
type RateLimitRule struct {
	Window time.Duration
	Max    int
	// Disabled turns rate limiting off for the matching paths (better-auth's `false`).
	Disabled bool
}

// Rate limit storages (RateLimitOptions.Storage).
const (
	RateLimitStorageMemory    = "memory"
	RateLimitStorageSecondary = "secondary-storage"
)

// GoAuthConfig holds top-level options better-auth doesn't have.
type GoAuthConfig struct {
	// TablePrefix is prepended to every table name (default "": better-auth's names user, session, ...).
	TablePrefix string
	// TableNames overrides tables per better-auth model name, like better-auth's modelName (e.g. {"user": "users"}).
	TableNames map[string]string
	// Naming selects the base naming of goauth's tables and columns: NamingBetterAuth (default, better-auth's
	// names, safe to share a database with TypeScript better-auth) or NamingGORM (the host's NamingStrategy
	// names them like any host model: users, sessions, team_members; see UseGORMNaming).
	Naming NamingPreset
	// ColumnCase selects the column spelling of NamingBetterAuth: ColumnSnake (default, user_id) or
	// ColumnCamel (better-auth's field names, userId). Ignored by NamingGORM.
	ColumnCase ColumnCase
	// Columns overrides columns per model and field, like better-auth's `fields` option: model name (e.g.
	// "user") -> field name (the json name, e.g. "emailVerified"; the Go field name works too) -> column name.
	Columns map[string]map[string]string
	// Migration selects what SetupGoAuth does with the schema: MigrateAuto (default), MigrateVerify (check
	// only, for hosts that own DDL through Atlas or their own migrations) or MigrateOff.
	Migration MigrationMode
	// SendEmailAsync sends verification, password-reset and email-OTP emails from a bounded background
	// worker instead of inside the request (nil = true). The request then answers in the same time
	// whether or not the address has an account, and a slow mail server does not hold requests; the
	// price is that a failing sender is only logged, not returned to the client. better-auth runs these
	// sends through runInBackgroundOrAwait. Set it to false to send inline and surface sender errors
	// (what tests and apps that must report delivery failures want).
	SendEmailAsync *bool
	// SendEmailTimeout bounds one background send (default 30s).
	SendEmailTimeout time.Duration
}

// NamingPreset selects where goauth's table and column names come from (see GoAuthConfig.Naming).
type NamingPreset = naming.Preset

// ColumnCase selects the column spelling of the better-auth naming preset (see GoAuthConfig.ColumnCase).
type ColumnCase = naming.ColumnCase

const (
	// NamingBetterAuth (zero value) uses better-auth's table names and snake_case columns.
	NamingBetterAuth = naming.PresetBetterAuth
	// NamingGORM lets the host's gorm NamingStrategy name goauth's tables and columns.
	NamingGORM = naming.PresetGORM
	// ColumnSnake (zero value) names columns user_id, email_verified, ...
	ColumnSnake = naming.ColumnSnake
	// ColumnCamel names columns after better-auth's fields: userId, emailVerified, ...
	ColumnCamel = naming.ColumnCamel
)

// UseGORMNaming switches goauth to the host's GORM naming conventions (config.GoAuth.Naming = NamingGORM). Use
// it for applications that do not share the database with TypeScript better-auth.
func (g *GoAuthConfig) UseGORMNaming() { g.Naming = NamingGORM }

// NamingConfig returns the naming configuration of the section.
func (g GoAuthConfig) NamingConfig() naming.Config {
	return naming.Config{
		Preset:      g.Naming,
		ColumnCase:  g.ColumnCase,
		TablePrefix: g.TablePrefix,
		TableNames:  g.TableNames,
		Columns:     g.Columns,
	}
}

// MigrationMode selects what SetupGoAuth does with the database schema (see GoAuthConfig.Migration).
type MigrationMode int

const (
	// MigrateAuto (zero value) creates and updates goauth's tables: the core migrator and every plugin migrator.
	MigrateAuto MigrationMode = iota
	// MigrateVerify runs no DDL and fails when a table or column goauth needs is missing.
	MigrateVerify
	// MigrateOff runs no DDL and checks nothing.
	MigrateOff
)

// SyncEmail returns a GoAuthConfig.SendEmailAsync value that sends emails inline (SendEmailAsync = config.SyncEmail()).
func SyncEmail() *bool { f := false; return &f }

// EmailSendAsync reports whether emails are sent in the background (the default).
func (g GoAuthConfig) EmailSendAsync() bool { return g.SendEmailAsync == nil || *g.SendEmailAsync }

// DeriveKey derives a purpose-specific key from secret (hex HMAC-SHA256), so one secret can feed several signers.
func DeriveKey(secret, purpose string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(purpose))
	return hex.EncodeToString(mac.Sum(nil))
}

//======================  other defaults ==============

type contextKey string

const httpRequestKey contextKey = "http_request"

// WithHTTPRequest stores the *http.Request in the context.
func WithHTTPRequest(ctx context.Context, req *http.Request) context.Context {
	return context.WithValue(ctx, httpRequestKey, req)
}

// GetHTTPRequest retrieves the *http.Request from the context.
func GetHTTPRequest(ctx context.Context) *http.Request {
	if req, ok := ctx.Value(httpRequestKey).(*http.Request); ok {
		return req
	}
	return nil
}

// type SecondaryStorage interface {
// 	Get(key string) (any, error)
// 	GetAndDelete(key string) (any, error)
// 	Set(key string, value string, ttl time.Duration) error
// 	Delete(key string) error
// }
