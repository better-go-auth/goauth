# Changelog

## v0.2.0 (2026-12-10)

This release swaps the database connection for a pluggable `Store`, adds `WWW-Authenticate` challenges to the guard errors, puts rate limiting on every goauth route, and fixes a set of session, two-factor and organization bugs. It has breaking changes: read **Upgrading** first.

```bash
go get github.com/better-go-auth/goauth@v0.2.0
```

### Upgrading from v0.1.x

1. **`GoAuthOptions.Conn` is replaced by `Store`.**

   ```go
   // before
   goauth.GoAuthOptions{Conn: db, HostModels: []any{&Post{}}}

   // after
   import "github.com/better-go-auth/goauth/src/storage/gormstore"

   goauth.GoAuthOptions{Store: gormstore.New(db, gormstore.WithHostModels(&Post{}))}
   ```

   Plugins read `InitContext.Store` instead of `InitContext.DB` / `Kit.DB`.

2. **Custom verification repositories must implement `CreateVerificationIfAbsent`.** It inserts a row only when its id is free (`ON CONFLICT DO NOTHING`) and reports whether it did. Two-factor uses it to create its counter rows atomically.

3. **Guard errors on host routes use your Huma error format.** `Authenticate`, `Authorize`, `Resolver.Require` and the org guards used to answer `{"code", "message"}` everywhere. On your own routes they now answer the way the rest of your API does (`huma.NewErrorWithContext`, usually `application/problem+json`). goauth's routes keep `{"code", "message"}`. To keep the old body on host routes, set `Advanced.GoAuth.OverrideHumaErrors`, or supply your own body with `Advanced.GoAuth.GuardErrorWriter`.

4. **Core routes are rate limited.** With `RateLimit.Enabled`, sign-in, sign-up and the other core routes are now limited, not only plugin routes. The defaults follow better-auth: 100 requests per 10s overall, and 3 per 10s on sign-in, sign-up, change-password and change-email. The routes that send email get 3 per 60s. Use `RateLimit.CustomRules` to change a path, or turn it off.

5. **A forwarded header that lists several addresses is ignored unless `TrustedProxies` is set.** The leftmost entry of `X-Forwarded-For` is whatever the client sent. Behind a proxy, list it in `Advanced.IPAddress.TrustedProxies`, or rate limits and session IPs fall back to the connection address.

### Added

- **Pluggable storage.** `storage.Store` (`Bind`, `Repositories`, `TxManager`, `Migrator`, plus an optional `SchemaVerifier`), with the GORM implementation in `src/storage/gormstore`.
- **`WWW-Authenticate` on guard errors** (RFC 6750 / RFC 9728). Every 401 carries a `Bearer` challenge, with `error="invalid_token"` when a bearer token was rejected. A 403 on a bearer request carries `error="insufficient_scope"`. `Advanced.GoAuth.Challenge` adds `Realm` and `ResourceMetadata` (the protected resource metadata URL that OAuth and MCP clients read), or turns the header off with `Disable`.
- **`Advanced.GoAuth.GuardErrorWriter`**, to replace the body of every guard rejection.
- **One rate limiter for every goauth route.** It applies better-auth's global, special, plugin and custom rules, in that order of precedence.
  - `RateLimit.CustomRules` keys a rule by path pattern: `*` matches within one segment and `**` across segments. `Disabled: true` turns limiting off for the path.
  - `RateLimit.Storage` takes `""`, `"memory"` or `"secondary-storage"`. `"secondary-storage"` shares the counters across instances through `GoAuthOptions.SecondaryStorage` (for example Redis), and startup fails if no secondary storage is configured. Unknown values are rejected at startup.
  - Plugins and email-otp share the same limiter and counters.
  - A refused request gets 429 `{"message": "Too many requests. Please try again later."}` with `X-Retry-After`.
- **Client IP resolution behind proxies** (`Advanced.IPAddress.TrustedProxies`, IPs or CIDR ranges):
  - The forwarded list is read right to left, past the trusted hops, and the first untrusted address is the client.
  - Forwarded headers are ignored when the connection does not come from a trusted proxy.
  - The connection address is the fallback.
  - IPv6 clients share one rate limit bucket per /64 (`IPv6Subnet`).
  - Invalid entries fail config validation.

### Fixed

- **Session**
  - `SingleSession` only revokes the user's other sessions once the sign-in completes. A password-only attacker stopped at two-factor can no longer sign the real user out.
  - Revoking a session by id works when sessions live only in secondary storage. It used to report success while the session stayed valid. An unknown id is now a 404.
- **Two-factor:** the challenge counter and the TOTP step rows are created atomically. Concurrent first guesses are no longer undercounted, and one code can no longer pass two simultaneous first sign-ins.
- **Access token:** injecting the token's session replaces any session cookie already on the request. A stale cookie, or another user's, no longer wins over a valid token.
- **Admin:** `update-user` with `banned: true` runs the same ban logic as `ban-user`, `UserBanned` hook included.
- **Organization**
  - `set-active` and `set-active-team` refresh the `session_data` cookie cache.
  - Renaming a role also renames it on pending invitations.
- **Generic OAuth:** a provider callback that fails early (an `error` param, or no `code`) still consumes the state row.
- **Plugin email and SMS:** phone-number SMS, magic-link, org invitations, two-factor OTP, the access-token code sender and the social sign-up verification mail honour `SendEmailAsync` like the core emails.
- **Username:** concurrent sign-ups with the same username answer `USERNAME_IS_ALREADY_TAKEN` when they hit the unique index.
- **User:** the GORM `UpdateUser` lowercases the email, as the memory repository already did.
- **Performance:** the unique-violation check no longer parses the schema's indexes on every request.
- **Guard errors on chi and mux:** headers are set before the status, so `Content-Type` is no longer lost.

### Tests

- The better-auth compatibility client is pinned to `better-auth ~1.6.16`. 1.7 removed `genericOAuthClient`.
- The compat client's committed `node_modules` symlink is removed and a lockfile is added.
