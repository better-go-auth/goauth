# Fix and Implementation Plan

> **Date:** November 28, 2026
> **Source of findings:** [`2026-11-28-consolidated-review.md`](2026-11-28-consolidated-review.md). IDs refer to it:
> - `N#` = new finding.
> - `A …` = existing audit item.
> - `C#` = the Claude review.
>
> **Rules for every fix:**
> - Write a failing test first, then the fix.
> - Keep existing step comments, and add `// Step N:` comments to new multi-step functions (per `AGENTS.md`).
> - Run `go test ./...` (minus `src/tests/compat`) and `go test -race` on the touched packages before ticking a box.
> - Tick the box (`[x]`) when a task is merged.

---

## Phase 0: Preparation (half a day)
- [x] **0.1** Add shared test helpers to `src/tests/helpers` so security tests are cheap to write:
  - set up auth with secondary storage plus `PreserveSessionInDatabase`;
  - set up auth with a two-factor user;
  - set up an org with owner, admin and member;
  - provide a fake OAuth provider (reuse `social/socialtest/fake_provider.go`).
- [x] **0.2** Consolidate the duplicated helpers, because several fixes below depend on correct not-found handling:
  - **`isNotFound`:** keep the `autherr` status-based version only and delete the substring copy in `email-otp/services/email_otp_service.go:153` (C5).
  - **`validEmail`:** keep one copy in `pluginkit`.
  - **Random strings:** make `randomString` in two-factor, social, passkey and one-time-token call `idgen`.

## Phase 1: Critical, ship immediately (1–2 days)
| # | Fix | Files | Test that must fail before the fix |
| :--- | :--- | :--- | :--- |
| [x] **1.1** (N1) | In `StateData.marshal`, delete every `stateKeys` key from the copied `AdditionalData` before the overlay. In `parseStateData`, keep `Link` only when the state came from a link endpoint: add an internal `linkFlow` flag, or set `Link` only through `generateState(link != nil)`. Run `CheckURL` on `ErrorURL` / `NewUserURL` at callback time too. | `social/services/state.go`, `social/services/service.go`, `generic-oauth/services/service.go` | Sign in with `additionalData.link={userId:victim}`; the callback must **not** create an account for `victim`. Also: `additionalData.errorURL=https://evil` must not redirect there. |
| [x] **1.2** (A CRIT-02) | In access-token `Login`, after `SignInEmail`, call `Hooks.TriggerAfterSignIn` with path `/sign-in/email` and the request. If it returns a challenge that replaces the session, revoke the temporary session and return the challenge body instead of tokens. Also fill `SessionMeta` (IP, user agent) from the request. | `access-token/services/serv.auth.go`, its Huma handler | A user with 2FA enabled calls `POST /login`; the response must contain `twoFactorRedirect`, not `accessToken`. |
| [x] **1.3** (N2) | Make `HTTPMiddleware` reuse the Huma middleware's check: blacklist, `resolveLiveSessionByID`, session exists. Extract one `validateAccessClaims(ctx, raw) (*Claims, bool)` and use it in both middlewares. | `access-token/access-token.plugin.go`, `access-token-middleware.go` | Sign out, then call an `HTTPMiddleware`-protected handler with the old JWT; `CtxClaims` must be absent. |

## Phase 2: Revocation and session integrity (2–3 days)
All of these are "a revoked session keeps working" bugs, so fix them together and test them with one table-driven test.

- [x] **2.1** (A HIGH-02 / C1) Fix `PreserveSessionInDatabase` resurrection:
  - In `Manager.Get` and `Manager.List`, skip the DB fallback when `secStore != nil && PreserveSessionInDatabase` (match better-auth: a cache miss means no session).
  - Make `Delete` write nothing new.
  - File: `app/services/session/manager.go`.
- [x] **2.2** (A Medium 5b, upgraded to High) Call `mgr.trackActive` in `Get`'s backfill (`manager.go:216-222`), so `DeleteUserSessions` and `RefreshUser` see backfilled sessions.
- [x] **2.3** (C4) In `Get` step 6, return the error when `FindUserByID` fails with something other than not-found, instead of `nil, nil`. Check that `session_routes.go:85` does not clear cookies on a 5xx.
- [x] **2.4** (A HIGH-05) Route admin `RevokeUserSession` through `sessionMgr.Delete`, resolving id to token first. Wire `SecondaryStorage` into the admin service in `admin.plugin.go`. Fire `TriggerSessionRevoked` for every session in `DeleteUserSessions`.
- [x] **2.5** (N4) Admin `BeforeSessionCreate`: return a non-not-found `err` instead of allowing the session (fail closed).
- [x] **2.6** (A HIGH-03) Cookie cache:
  - In `ReadSessionData`, reject a payload whose `Session.ExpiresAt` has passed.
  - Cap `session_data` expiry at `Session.ExpiresAt`.
  - Make `RefreshCache` re-validate against `Manager.Get` at least once per `UpdateAge`.
  - Files: `providers/cookies/cookie_cache.go`, `session_routes.go`.
- [x] **2.7** (N15) `pluginkit.ReplaceSession`: copy `ActiveTeamID`, and return the old session's `Delete` error.
- [x] **2.8** (N10) Make `TriggerSessionRevoked` and `TriggerUserDeleted` run every hook and return `errors.Join` of the failures.
- [x] **2.9** (A Medium 5a) Pass `dontRemember` to `SessionCookiesWithData` on refresh (`session_routes.go:94`).
- [x] **2.10** (C10) Default `ImpersonationSessionExpiresIn` to 1h. In `ShouldRefresh`, skip refresh for sessions with `ImpersonatedBy` set (or store each session's own lifetime).
- [x] **2.11** (found in Phase 1) Access-token refresh tokens and access JWTs with secondary storage only:
  - Resolve sessions through the session manager (`Get`, `List`) instead of the DB session table (`resolveLiveSessionByID`, `FindByRefreshToken`, `RefreshTokens`, `DeleteSession`), so all four storage layouts work and `PreserveSessionInDatabase` rows never revive a session.
  - Index `sid -> token` at `/login`; remove the Phase 1 test skips for secondary-only and preserve.
  - Files: `plugins/access-token/access-token-middleware.go`, `access-token-signout.go`, `services/serv.session.go`, `services/serv.auth.go`; `ISessionManager.List`.

**Done when:** one test table covers sign-out, revoke, ban, password-reset revoke and admin revoke across {DB only, secondary storage only, both, both plus preserve}, and in every case the old token gets "no session".

## Phase 3: Org authorization (2 days)
- [x] **3.1** (N3) Add the creator-role guard to the service layer:
  - `UpdateMemberRole` rejects assigning the creator role, or changing a creator-role member, unless the requester holds the creator role.
  - `InviteMember` rejects inviting with the creator role unless the inviter holds it.
  - Both check that the role exists (built-in or dynamic) and return better-auth's error codes.
- [x] **3.2** (A CRIT-01) Move the handler's checks (org membership, `target.OrganizationID == input.OrganizationID`, owner demotion) into `OrgService.UpdateMemberRole`, and keep the handler thin.
- [x] **3.3** (N6) Add `hasRole(member, role string) bool` built on `SplitRoles`, using `Config.CreatorRole`. Replace every `Role == OrgRoleOwner` comparison.
- [x] **3.4** (A HIGH-08.1/.2) Make `InviteMember` check `team.OrganizationID`. On `RemoveMember` and `LeaveOrganization`, delete the user's team rows. Make `SetActiveTeam` check membership of the team's org.
- [x] **3.5** (A HIGH-08.4, N7) Accept and limit races:
  - Run `UPDATE invitation SET status='accepted' WHERE id=? AND status='pending'` inside the transaction and fail when 0 rows change.
  - Add a unique `(organization_id, user_id)` index on `member`.
  - Return count errors instead of skipping limits, and move count plus insert into the transaction.
- [x] **3.6** (N8) Stop discarding `CreateTeamMember` errors inside transactions.
- [x] **3.7** Org functional bugs from audit §3.8:
  - `DeleteOrg` uses the resolved `orgID`.
  - Delete teams, team members and roles on org delete.
  - Pass the session *token* (not the ID) to `sessionMgr.Get` in SetActive and Leave.
  - Gate the roles L1 cache on `CacheRoles`.
  - Update `Member.Role` when a role is renamed.
  - Fire `TriggerActiveOrgChanged` only after a successful update (N14).

## Phase 4: OTP, 2FA and brute-force protection (2 days)
- [x] **4.1** (A HIGH-06 / C3) Email-OTP `VerifyEmail`, `SignInWithProfile`, `ResetPassword` and `ChangeEmail`: call `verifyOTPAttempt(..., consumeOnSuccess=true)` and remove the later `DeleteVerificationByIdentifier`. Apply the same change to phone-number `ResetPassword` using `DeleteVerificationIfValue`.
- [x] **4.2** (N5) Phone-number `SignIn`:
  - Verify the password before issuing a code.
  - Store the code as `code:0`.
  - Don't re-issue while an unexpired code exists (reuse it, as email-otp does).
- [x] **4.3** (A HIGH-07.1, C8) Add an attempt counter to the `2fa-<id>` pending row: increment it on a wrong TOTP or backup code, and delete the row at `AllowedAttempts`. Store the last accepted TOTP counter so the same code can't be replayed.
- [x] **4.4** (C2, N20) Two-factor `Enable`:
  - Write the secret row first.
  - Flip `TwoFactorEnabled` in the same transaction, and only after the write succeeds.
  - Never carry `Verified=true` over to a new secret.
  - On `Disable`, delete all `trust-device-*` rows for the user (A HIGH-07.3).
- [x] **4.5** (N9, C6) Rate limiting:
  - Make the global and email-OTP limiters use per-key locking or an atomic store `Update`/`INCR`.
  - Fail closed (or log at error level) on store errors.
  - Prune expired in-memory buckets on a timer.
  - Decide on, and document, defaulting `RateLimit.Enabled` to true when `BaseURL` is https. (Decided: not defaulted; `Validate` logs a warning instead. See the checklist's Known limitations.)
- [x] **4.6** Move email-OTP `ResetPassword` hashing after OTP verification (C11b), and use rejection sampling in `generateNumericCode` (A Low).

## Phase 5: Admin, OAuth and adapters (2–3 days)
- [x] **5.1** (A HIGH-01) Admin `UpdateUser`: map an explicit allowlist from JSON keys to fields in the service. Reject unknown keys. Revoke or refresh sessions when role or ban changes.
- [x] **5.2** (N12, N13) Add the ban and remove self-checks. Add the `deleted_at IS NULL` filter to the admin repo's list, set-role, ban and unban queries.
- [x] **5.3** (Improvement 2, A §3.8) Share one `callbackLink` between social and generic-oauth, enforcing `LinkingEnabled` and `emailVerified`. Return errors from `UpdateAccount` on re-link (N17). Consume database state atomically.
- [x] **5.4** (A HIGH-10) OAuth validation:
  - `jwt.WithExpirationRequired()` in the OIDC and jwt plugin verifiers.
  - Require a non-empty `sub`.
  - Drop JWKs past their grace period.
  - Require `userinfo.sub == id_token.sub` in the generic provider.
  - Restrict `*://` origin patterns to http and https.
  - Escape Discord scopes.
- [x] **5.5** (A Medium 1, 2, 3) Adapters:
  - Fiber: write `Set-Cookie` with `Header.Add`.
  - Match on the operation path, not the URL, in the security middleware and ResponseHooks, so prefix and group mounting keeps working.
  - Bearer, access-token and jwt: append to the response `Access-Control-Expose-Headers` instead of overwriting it.
  - Bearer: when a bearer token is present, replace the session cookie.
- [x] **5.6** (A HIGH-04) `AuthenticateOptional`: when `RequireAuth` is set, require `CtxClaims` to be populated after the `a.b.c` shortcut. Restore the revocation check and enforce the `Bearer` scheme.
- [x] **5.7** (N11) jwt plugin: give the `Resolver` the `ISessionManager` interface, or fail `Init` without a concrete manager.

## Phase 6: Hardening and lower-severity items (ongoing)
- [x] **6.1** (C7, N18) Timing: send verification, reset and OTP emails through a background sender, with a configurable `GoAuth.SendEmailAsync` that defaults to true. Run the dummy hash on every early-reject sign-in branch (phone, username).
- [x] **6.2** (A HIGH-09) Passkey:
  - Tag the ceremony type in `challengeData`.
  - Add a unique index on `credential_id` and a pre-check before `Create`.
  - Honour the configured `UserVerification`.
- [x] **6.3** (A HIGH-11.1) Username: validate a username derived from `displayUsername` in `OnUserInput`.
- [x] **6.4** Config (A §3.8a):
  - Fill `RefreshCache.UpdateAge` only when it is enabled.
  - Reset cached secure and domain values in `SetDefaults`.
  - Make `Validate` reject `MinPasswordLength > MaxPasswordLength` and non-http(s) `BaseURL`.
- [x] **6.5** Repos (A §3.7):
  - In the gorm user and account updates, add the `deleted_at` filter and a `RowsAffected` check, and return `NotFoundErr`.
  - Add the email-uniqueness check to the memory repo's `UpdateUser`.
- [x] **6.6** Remaining Low items:
  - Implement `SingleSession` or remove it.
  - Remove the dead `finalizeHeaders` in bearer (N16).
  - Make the anonymous email use `idgen.RandomID()` (N19).
  - Make the one-time-token custom mode without a `Hash` fail at init.
  - Snapshot the hook slices before running callbacks.
  - Run the multi-session sign-out hook only on status < 400.
  - Magic-link: don't set `EmailVerified` locally when the DB update failed (C11d).
- [x] **6.7** (found in Phase 3) Reject/cancel invitation require `pending` (reject also checks email and expiry in the service); legacy `isOrgAdmin` no longer lets an admin pass `organization:delete`; set-active-organization clears `ActiveTeamID` when the organization changes.

---

## Suggested ordering and ownership
| Order | Phase | Can run in parallel with | Risk if delayed |
| :---: | :--- | :--- | :--- |
| 1 | Phase 1 (1.1, 1.2, 1.3) | each other (separate files) | Account takeover or 2FA bypass in production |
| 2 | Phase 2 | Phase 3 | Revoked or banned users keep access |
| 2 | Phase 3 | Phase 2 | Org privilege escalation |
| 3 | Phase 4 | Phase 5 | Brute force on OTP and TOTP |
| 3 | Phase 5 | Phase 4 | Admin escalation and OAuth edge cases |
| 4 | Phase 6 | none | Low |

## Verification checklist (per phase)
- [ ] The new regression tests fail on `main` and pass on the branch.
- [ ] `go vet ./...` is clean, and `go test ./...` passes (excluding `src/tests/compat`).
- [ ] `go test -race` passes on `src/app/...` and `src/plugins/...`.
- [ ] The compat suite (`src/tests/compat`, needs Node and `better-auth`) passes for the Phase 1, 2 and 4 changes, so wire compatibility with the TS client is unchanged.
- [ ] The matching finding in `2026-11-28-consolidated-review.md` is marked fixed, with the commit hash.
