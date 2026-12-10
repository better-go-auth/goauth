package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"time"
)

// SetDefaults sets sensible default values for unspecified options.
func (opts *AuthConfig) SetDefaults() {
	// 1. Resolve BaseURL from environment variables if not explicitly provided (Better Auth standard)
	if opts.BaseURL == "" {
		opts.BaseURL = os.Getenv(BaseURLEnvVar)
		if opts.BaseURL == "" {
			opts.BaseURL = os.Getenv(NextBaseURLEnvVar)
		}
	}
	// 2. Set default application name and routes mount path
	if opts.AppName == "" {
		opts.AppName = DefaultAppName
	}
	if opts.BasePath == "" {
		opts.BasePath = "/api/auth"
	}
	// 3. Resolve Secret like better-auth: options.secret || $BETTER_AUTH_SECRET || $AUTH_SECRET ||
	// DEFAULT_SECRET. The development default is refused in production by Validate; with
	// Advanced.GoAuth.RequireSecret a missing secret is an error everywhere (goauth's old behaviour).
	if opts.Secret == "" {
		opts.Secret = os.Getenv(SecretEnvVar)
	}
	if opts.Secret == "" {
		opts.Secret = os.Getenv(AuthSecretEnvVar)
	}
	if opts.Secret == "" && !opts.Advanced.GoAuth.RequireSecret {
		opts.Secret = DefaultDevSecret
	}
	// 4. Set session updatable fields default
	if opts.Session.GoAuth.UpdatableFields == nil {
		opts.Session.GoAuth.UpdatableFields = DefaultUpdatableSessionFields
	}
	// 5. Set advanced cookie prefix and IPv6 subnet defaults
	if opts.Advanced.CookiePrefix == "" {
		opts.Advanced.CookiePrefix = DefaultCookiePrefix
	}
	if opts.Advanced.IPAddress.IPv6Subnet <= 0 {
		opts.Advanced.IPAddress.IPv6Subnet = DefaultIPv6Subnet
	}

	// 6. Set email and password length constraints and reset token lifetime defaults
	if opts.EmailAndPassword.MinPasswordLength <= 0 {
		opts.EmailAndPassword.MinPasswordLength = 8
	}
	if opts.EmailAndPassword.MaxPasswordLength <= 0 {
		opts.EmailAndPassword.MaxPasswordLength = 128
	}
	if opts.EmailAndPassword.ResetPasswordTokenExpiresIn <= 0 {
		opts.EmailAndPassword.ResetPasswordTokenExpiresIn = time.Hour
	}
	// 7. Cache SecureCookies/CookieDomain to avoid url.Parse per request. The uncached getters are used so
	// a second SetDefaults call (after BaseURL or Advanced changed) recomputes instead of re-reading the
	// values cached by the first call.
	{
		sc := opts.SecureCookies()
		opts.cachedSecure = &sc
		opts.cachedCookieDomain = opts.CookieDomain()
		opts.cachedDomainOnce = true
	}

	// 8. Set session storage and lifetime defaults
	if !opts.Session.StoreSessionInDatabaseSet && !opts.Session.StoreSessionInDatabase {
		opts.Session.StoreSessionInDatabase = true
	}
	if opts.Session.ExpiresIn <= 0 {
		opts.Session.ExpiresIn = 7 * 24 * time.Hour
	}
	if opts.Session.UpdateAge <= 0 {
		opts.Session.UpdateAge = 24 * time.Hour
	}
	if opts.Session.FreshAge == 0 {
		opts.Session.FreshAge = 24 * time.Hour
	}
	// 9. Set email verification and user deletion token lifetime defaults
	if opts.EmailVerification.ExpiresIn <= 0 {
		opts.EmailVerification.ExpiresIn = time.Hour
	}
	if opts.User.DeleteUser.DeleteTokenExpiresIn <= 0 {
		opts.User.DeleteUser.DeleteTokenExpiresIn = 24 * time.Hour
	}
	if opts.EmailVerification.GoAuth.CodeExpiresIn <= 0 {
		opts.EmailVerification.GoAuth.CodeExpiresIn = 15 * time.Minute
	}
	// 10. Set CookieCache defaults if enabled (Better Auth standards: 5m, compact, version 1)
	if opts.Session.CookieCache != nil && opts.Session.CookieCache.IsEnabled() {
		if opts.Session.CookieCache.MaxAge <= 0 {
			opts.Session.CookieCache.MaxAge = 5 * time.Minute
		}
		if opts.Session.CookieCache.Strategy == "" {
			opts.Session.CookieCache.Strategy = CookieCacheStrategyCompact
		}
		if opts.Session.CookieCache.Version == "" {
			opts.Session.CookieCache.Version = "1"
		}
		// only an enabled refresh gets an UpdateAge: a non-zero UpdateAge by itself makes IsRefreshEnabled true,
		// so filling it for a disabled RefreshCache would switch the refresh on
		if rc := opts.Session.CookieCache.RefreshCache; rc != nil && rc.Enabled && rc.UpdateAge <= 0 {
			rc.UpdateAge = opts.Session.CookieCache.MaxAge / 5
		}
	}
}

// devSecretWarning logs the development-secret warning once per process instead of once per setup.
var devSecretWarning sync.Once

// rateLimitWarning logs the "rate limiting is off" warning once per process.
var rateLimitWarning sync.Once

// Validate verifies that required options are present and valid.
func (opts *AuthConfig) Validate() error {
	// 1. Validate BaseURL (required in Better Auth; checked here or from environment)
	if opts.BaseURL == "" {
		return fmt.Errorf("goauth: BaseURL (or $%s) is required", BaseURLEnvVar)
	}
	u, err := url.Parse(opts.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("goauth: BaseURL %q must be an absolute URL", opts.BaseURL)
	}
	// links, redirects and the Secure cookie flag are derived from it, so only http(s) makes sense
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("goauth: BaseURL %q must use the http or https scheme", opts.BaseURL)
	}
	// a password length window with no valid value would reject every sign-up and reset
	if opts.EmailAndPassword.MinPasswordLength > 0 && opts.EmailAndPassword.MaxPasswordLength > 0 &&
		opts.EmailAndPassword.MinPasswordLength > opts.EmailAndPassword.MaxPasswordLength {
		return fmt.Errorf("goauth: EmailAndPassword.MinPasswordLength (%d) must not exceed MaxPasswordLength (%d)",
			opts.EmailAndPassword.MinPasswordLength, opts.EmailAndPassword.MaxPasswordLength)
	}

	// 2. Validate CrossSubDomainCookies requirements
	if opts.Advanced.CrossSubDomainCookies.Enabled && opts.CookieDomain() == "" {
		return errors.New("goauth: CrossSubDomainCookies requires Domain or BaseURL")
	}

	// 3. Validate Secret presence and recommended length
	if opts.Secret == "" {
		return fmt.Errorf("goauth: Secret (or $%s / $%s) is required", SecretEnvVar, AuthSecretEnvVar)
	}
	// a public development secret would let anyone forge cookies and tokens, so production refuses it
	if IsDevSecret(opts.Secret) {
		if IsProduction() {
			return errors.New("goauth: you are using the default secret; set a random BETTER_AUTH_SECRET in production")
		}
		devSecretWarning.Do(func() {
			slog.Warn("goauth: Secret is a public development default; never use it in production")
		})
	}
	if len(opts.Secret) < MinSecretLength {
		slog.Warn("goauth: Secret is shorter than recommended", "min", MinSecretLength, "len", len(opts.Secret))
	}
	// an https deployment (or GO_ENV/NODE_ENV=production) without the rate limiter only has the per-code
	// attempt counters against brute force; the limiter is not switched on silently (see RateLimitOptions)
	if !opts.RateLimit.Enabled && (u.Scheme == "https" || IsProduction()) {
		rateLimitWarning.Do(func() {
			slog.Warn("goauth: RateLimit.Enabled is false; enable it in production (better-auth enables it there by default)")
		})
	}

	// validate the rate limit storage and the trusted proxy list up front, so a typo fails at startup
	switch opts.RateLimit.Storage {
	case "", RateLimitStorageMemory, RateLimitStorageSecondary:
	default:
		return fmt.Errorf("goauth: RateLimit.Storage %q is not supported (use %q or %q)", opts.RateLimit.Storage, RateLimitStorageMemory, RateLimitStorageSecondary)
	}
	for _, p := range opts.Advanced.IPAddress.TrustedProxies {
		if _, err := ParseTrustedProxy(p); err != nil {
			return fmt.Errorf("goauth: Advanced.IPAddress.TrustedProxies: %w", err)
		}
	}

	// 4. Validate the ID format
	if _, err := opts.Advanced.Database.IDGenerator(); err != nil {
		return fmt.Errorf("goauth: Advanced.Database.IDFormat: %w", err)
	}

	// 5. Validate CookieCache if enabled
	if opts.Session.CookieCache != nil && opts.Session.CookieCache.IsEnabled() {
		switch opts.Session.CookieCache.Strategy {
		case CookieCacheStrategyCompact, CookieCacheStrategyJwt, CookieCacheStrategyJwe, "":
		default:
			return fmt.Errorf("goauth: invalid cookieCache strategy %q (must be compact, jwt, or jwe)", opts.Session.CookieCache.Strategy)
		}
		if opts.Session.CookieCache.MaxAge < 0 {
			return errors.New("goauth: cookieCache maxAge cannot be negative")
		}
	}
	return nil
}
