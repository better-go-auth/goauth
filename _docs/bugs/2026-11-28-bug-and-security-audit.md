# Codebase Bug and Security Audit Report

> **Date:** November 28, 2026  
> **Target:** `github.com/better-go-auth/goauth` (commit `11b0115`)  
> **Scope:** Core auth, session management, HTTP/router adapters, providers, repositories, configuration, and all plugins.

---

## Executive Summary

### Static Analysis & Test Verification
- **`go vet ./...`**: Passed with 0 issues.
- **`go test ./...`**: All Go-only packages passed. [`src/tests/compat`](../../src/tests/compat) failed (`TestOfficialBetterAuthClient*`) because the Node.js `better-auth` npm package is not installed in this environment (`ERR_MODULE_NOT_FOUND`).
- **`go test -race` (`src/app/...`, `src/providers/...`, `src/common/...`, `src/config/...`, `src/plugins/...`)**: Passed with no data races detected.
- **Status of [`_docs/audit/vulnerability-and-bug-audit.md`](../audit/vulnerability-and-bug-audit.md)**: All previously tracked open vulnerabilities and bugs (`VULN-01`, `VULN-04`, `VULN-05`, `BUG-01`, `BUG-03`, `BUG-04`, `BUG-05`, `BUG-06`, `BUG-08`) have been patched, though an OTP replay TOCTOU race remains in `email-otp` (see `BUG-08`).

### Findings Overview
| Severity | Count | Summary |
| :--- | :---: | :--- |
| **Critical** | 2 | Cross-tenant `OrgService.UpdateMemberRole` missing authZ; 2FA bypass in `access-token` `Login` |
| **High** | 11 | Admin `UpdateUser` mass assignment, revoked session resurrection with `PreserveSessionInDatabase`, `CookieCache` ignoring `Session.ExpiresAt`, `AuthenticateOptional` `a.b.c` bypass, admin session revocation gaps, `email-otp`/`phone-number` OTP replay, `two-factor` TOTP brute force & OTP replay, `org` cross-tenant team injection & legacy delete bypass, `passkey` cross-ceremony challenge confusion & duplicate credentials, `social`/`generic-oauth`/`jwt` validation gaps, `username` sign-up bypass |
| **Medium** | 16 | Fiber multi-cookie folding, prefix/group router middleware bypass, `Access-Control-Expose-Headers` clobbering, `bearer` + stale cookie 401, `set-active-team` null unset no-op, `dontRemember` lost on refresh, `Get` cache backfill missing `trackActive`, `SingleSession` unimplemented, `NewDefaultAuthenticator` unsigned/hardcoded cookie, `ClientIP` trusting `X-Forwarded-For`, memory store/rate limiter bugs, GORM/memory repo contract gaps, `CookieCache.IsRefreshEnabled` config bug, `SetDefaults` stale cache |
| **Low / Edge** | 6 | Hook lock held across callbacks, `multi-session` sign-out hook on 4xx, `anonymous` missing 2FA link paths, `UpdateUser` `null` inconsistency, `one-time-token` custom hash silent fallback, `email-otp` modulo bias |

---

## 1. Critical Security Vulnerabilities

### CRIT-01: Missing Authorization and Tenant Isolation in `OrgService.UpdateMemberRole`
- **Location:** [`src/plugins/org/services/serv.member.org.go:55-104`](../../src/plugins/org/services/serv.member.org.go#L55-L104)
- **Root Cause:**
  ```go
  func (s *OrgService) UpdateMemberRole(ctx context.Context, input dtos.UpdateMemberRoleInput, requestingUserID string) (*models.Member, error) {
      target, err := s.memberRepo.GetMemberByID(ctx, input.MemberID)
      if err != nil || target == nil {
          return nil, orgerrors.ErrMemberNotFound
      }
      // No check that requestingUserID belongs to target.OrganizationID or has permission
      // No check that target.OrganizationID == input.OrganizationID
      // No check preventing owner demotion
  ```
  While the Huma HTTP handler checks `RequireOrgOp` and `targetMember`, the service method `OrgService.UpdateMemberRole` performs zero membership/permission checks on `requestingUserID`, does not verify `target.OrganizationID == input.OrganizationID`, and does not guard against demoting an `owner` (unlike `RemoveMember` at lines 106–121).
- **Impact:** Any Go caller invoking `OrgService.UpdateMemberRole` can escalate or modify the role of any member in any organization regardless of caller membership or privileges.
- **Remediation:** Enforce `isOrgAdmin(ctx, input.OrganizationID, requestingUserID, "member", "update")`, verify `target.OrganizationID == input.OrganizationID`, and prevent demoting the organization owner unless permitted.

---

### CRIT-02: 2FA (`AfterSignIn`) Bypass in `access-token` `POST /login`
- **Location:** [`src/plugins/access-token/services/serv.auth.go:144-171`](../../src/plugins/access-token/services/serv.auth.go#L144-L171) (compare [`src/app/adapters/huma/auth_routes.go:83-94`](../../src/app/adapters/huma/auth_routes.go#L83-L94))
- **Root Cause:**
  ```go
  signInResult, err := aus.coreAuthSvc.SignInEmail(ctx, model_dtos.SignInEmailInput{
      Email:    input.LoginInfo,
      Password: input.Password,
  }, authint.SessionMeta{})
  ...
  tokens, err := aus.SesSvc.Tokens(&signInResult.Session.Session, signInResult.User.Role)
  ```
  In core `/sign-in/email`, `Hooks.TriggerAfterSignIn` (which the `two-factor` plugin uses to intercept sign-in and require TOTP/OTP) is invoked by the Huma handler after `SignInEmail`. `access-token`'s `Login` calls `coreAuthSvc.SignInEmail` directly and immediately issues Access + Refresh JWTs without triggering `AfterSignIn` interceptors (and passes empty `SessionMeta{}`).
- **Impact:** Any user with 2FA enabled can authenticate via `POST /login` and obtain valid Access + Refresh tokens while completely bypassing 2FA.
- **Remediation:** Run `Hooks.TriggerAfterSignIn` in `access-token` `Login` before issuing tokens (returning/forwarding the challenge response and revoking the temporary session when `ch.Replaces()` is true), and populate `SessionMeta` from the request context.

---

## 2. High-Severity Vulnerabilities & Bugs

### HIGH-01: Mass Assignment & Permission Bypass in `AdminHandler.UpdateUser` / `AdminRepo.UpdateUser`
- **Locations:**
  - [`src/plugins/admin/adapters/huma/admin.huma.user.handlers.go:200-289`](../../src/plugins/admin/adapters/huma/admin.huma.user.handlers.go#L200-L289)
  - [`src/plugins/admin/services/serv.admin.go:290-308`](../../src/plugins/admin/services/serv.admin.go#L290-L308)
  - [`src/plugins/admin/repository/gorm/admin_repo.go:360-371`](../../src/plugins/admin/repository/gorm/admin_repo.go#L360-L371)
- **Root Cause:** `checkUpdateUserFields` only checks exact camelCase JSON keys (`"role"`, `"banned"`, `"banReason"`, `"banExpires"`, `"email"`, `"emailVerified"`), and `AdminService.UpdateUser` only blocks `"password"`. `AdminRepo.UpdateUser` passes `input.Data` straight into GORM `.Updates(updates)`, which resolves both PascalCase Go field names (`"Role"`, `"Banned"`, `"EmailVerified"`, `"ID"`, `"DeletedAt"`) and snake_case DB column names (`"email_verified"`, `"ban_reason"`, `"ban_expires"`, `"deleted_at"`, `"id"`). Role/ban changes via `UpdateUser` also never refresh or revoke cached sessions.
- **Impact:** A moderator/admin holding `user:update` (without `user:set-role`, `user:ban`, or `user:set-email`) can escalate privileges to `"admin"`, ban/unban users, verify emails, or mutate arbitrary `User` columns using PascalCase or snake_case keys.
- **Remediation:** Allowlist and map `input.Data` keys explicitly in `AdminService.UpdateUser` before calling `AdminRepo.UpdateUser`, and refresh/revoke sessions when sensitive fields change.

---

### HIGH-02: Revoked Sessions Resurrected from DB When `PreserveSessionInDatabase` + `SecondaryStorage` Are Enabled
- **Locations:**
  - [`src/app/services/session/manager.go:168-226`](../../src/app/services/session/manager.go#L168-L226) (`Get`)
  - [`src/app/services/session/manager.go:351-355`](../../src/app/services/session/manager.go#L351-L355) (`Delete`)
  - [`src/app/services/session/manager.go:385-389`](../../src/app/services/session/manager.go#L385-L389) (`DeleteUserSessions`)
- **Root Cause:** When `secStore != nil` and `PreserveSessionInDatabase == true`, `Delete` and `DeleteUserSessions` remove sessions from `secStore` and intentionally skip deleting DB rows. However, `Get` does not check `PreserveSessionInDatabase` or any revocation tombstone before falling back to `sessionsRepo.FindSession(ctx, tok)` when `storeInDB()` is true.
- **Impact:** Any revoked session (`SignOut`, `RevokeSession`, `RevokeSessions`, `RevokeOtherSessions`, user ban, password reset) misses `secStore`, reloads from the preserved DB row, backfills itself back into `secStore`, and remains valid until `ExpiresAt`. (`List` at lines 541–553 also continues listing preserved revoked sessions.)
- **Remediation:** Either record revocation markers in `secStore` (or track a `revoked_at` column in DB) or disallow DB fallback in `Get`/`List` when `PreserveSessionInDatabase` is enabled without a revocation check.

---

### HIGH-03: Cookie Cache (`session_data`) Ignores `Session.ExpiresAt` and Permits Indefinite Extension
- **Locations:**
  - [`src/providers/cookies/cookie_cache.go:55-180`](../../src/providers/cookies/cookie_cache.go#L55-L180)
  - [`src/app/adapters/huma/session_middleware.go:69-76`](../../src/app/adapters/huma/session_middleware.go#L69-L76)
  - [`src/app/adapters/huma/session_routes.go:61-75`](../../src/app/adapters/huma/session_routes.go#L61-L75)
- **Root Cause:** `CreateSessionDataCookie` sets cache `ExpiresAt = now + cookieCache.EffectiveMaxAge()` without capping to `sw.Session.ExpiresAt`. Neither `ReadSessionData`, `Resolver.Resolve`, `handler.session`, nor `ShouldRefreshCookieCache` checks `payload.Session.ExpiresAt`. Meanwhile, `session_token` has no embedded expiry.
- **Impact:**
  1. If `CookieCache.MaxAge` exceeds the session's remaining lifetime, expired sessions remain accepted on `session_data` hits.
  2. When `RefreshCache` is enabled, calling `GET /get-session` before `payload.ExpiresAt` lapses issues a fresh `session_data` cookie (`now + MaxAge`) without hitting the DB or checking `Session.ExpiresAt`, allowing indefinite extension of expired or deleted sessions.
- **Remediation:** Reject cached payloads where `time.Time(payload.Session.ExpiresAt).Before(time.Now())` in `ReadSessionData`, cap cache TTL/expiry at `sw.Session.ExpiresAt`, and prevent `RefreshCache` from extending past `Session.ExpiresAt`.

---

### HIGH-04: `AuthMiddleware.AuthenticateOptional` / `AuthenticateIfToken` Bypasses `RequireAuth: true` on `a.b.c` Bearer Headers
- **Location:** [`src/common/middleware/middleware.go:101, 163, 178-207`](../../src/common/middleware/middleware.go#L178-L207)
- **Root Cause:**
  ```go
  if bearer != "" && strings.Count(bearer, ".") == 2 {
      next(ctx)
      return
  }
  ```
  When `Authorization: Bearer x.y.z` (any three dot-separated segments) is sent, `AuthenticateOptional` calls `next(ctx)` without validating the token or setting `CtxClaims`—even when `AuthOpt{RequireAuth: true}` is passed. In `SetupGoAuth`, transport middlewares (`access-token`) run before route middlewares; if `access-token` is not installed or did not populate `CtxClaims` for a bad JWT, `AuthenticateOptional(AuthOpt{RequireAuth: true})` passes the request through instead of returning `401`.
  Additionally, lines 199–206 have the `m.revocation.IsRevoked` check commented out, and lines 101 & 163 split `Authorization` on `" "` without verifying the `"Bearer"` scheme prefix.
- **Impact:** Unauthenticated requests carrying `Authorization: Bearer a.b.c` bypass `RequireAuth: true` on `AuthenticateOptional` / `AuthenticateIfToken`; revoked sessions bypass revocation checks in `AuthenticateOptional`.
- **Remediation:** Require valid `CtxClaims` (or reject when `requireAuth == true` and claims were not populated), re-enable the revocation check, and enforce `strings.EqualFold(parts[0], "bearer")`.

---

### HIGH-05: Admin Session Revocation Skips `sessionMgr.Delete`, Secondary Storage, and `OnSessionRevoked`
- **Locations:**
  - [`src/plugins/admin/services/serv.session.admin.go:32-72`](../../src/plugins/admin/services/serv.session.admin.go#L32-L72)
  - [`src/plugins/admin/admin.plugin.go:164-195`](../../src/plugins/admin/admin.plugin.go#L164-L195)
  - [`src/app/services/session/manager.go:369-391`](../../src/app/services/session/manager.go#L369-L391) (`DeleteUserSessions`)
- **Root Cause:** `AdminService.RevokeUserSession` deletes directly via `s.adminRepo.RevokeUserSession` instead of `s.sessionMgr.Delete`, and `s.secondaryStorage` is never wired in `admin.plugin.go` (always `nil`). Moreover, revoking by `id` leaves `token == ""`, and `session.Manager.DeleteUserSessions` never triggers `OnSessionRevoked` hooks.
- **Impact:** `POST /admin/revoke-user-session` leaves the session cached in `SecondaryStorage`, leaves `active-sessions-<userId>` stale, and never notifies `OnSessionRevoked` (so `access-token` JWTs remain valid until expiry).
- **Remediation:** Route `AdminService.RevokeUserSession` through `sessionMgr.Delete` (resolving `token` by `id` first when only `id` is supplied), wire `SecondaryStorage` properly, and emit `SessionRevoked` hooks for `DeleteUserSessions` when needed.

---

### HIGH-06: OTP Replay via TOCTOU Race in `email-otp` and `phone-number`
- **Locations:**
  - `email-otp`: [`email_otp_service.go:655-683`](../../src/plugins/email-otp/services/email_otp_service.go#L655-L683) (`VerifyEmail`), [`722-789`](../../src/plugins/email-otp/services/email_otp_service.go#L722-L789) (`SignInWithProfile`), [`842-878`](../../src/plugins/email-otp/services/email_otp_service.go#L842-L878) (`ResetPassword`), [`email-otp-pwd.go:85-125`](../../src/plugins/email-otp/services/email-otp-pwd.go#L85-L125) (`ChangeEmail`)
  - `phone-number`: [`phone_number_service.go:459-517`](../../src/plugins/phone-number/services/phone_number_service.go#L459-L517) (`ResetPassword`)
- **Root Cause:**
  - `email-otp` passes `consumeOnSuccess = false` to `verifyOTPAttempt`, then deletes the verification row later inside `withTx` via `DeleteVerificationByIdentifier`.
  - `phone-number`'s `ResetPassword` calls non-consuming `checkCode` in Step 1 and deletes the row in Step 5 after scrypt hashing and transaction execution.
- **Impact:** Concurrent requests presenting the same valid OTP can all pass verification before deletion executes, allowing single-use OTP replay (multiple sessions, duplicate hooks, or racing password/email changes). In `email-otp`, vetoing hooks or banned-user rejections also leave the OTP unconsumed.
- **Remediation:** Atomically consume the OTP (`consumeOnSuccess = true` / `DeleteVerificationIfValue`) before applying state changes.

---

### HIGH-07: `two-factor` TOTP Brute Force (Default Config), Unconsumed Signed-In OTPs, & Lingering `trust_device` Cookies
- **Locations:**
  - [`src/plugins/two-factor/services/service.go:422-451`](../../src/plugins/two-factor/services/service.go#L422-L451) (`Disable`)
  - [`src/plugins/two-factor/services/service.go:491-538`](../../src/plugins/two-factor/services/service.go#L491-L538) (`VerifyTOTP`)
  - [`src/plugins/two-factor/services/service.go:580-644`](../../src/plugins/two-factor/services/service.go#L580-L644) (`VerifyOTP`)
  - [`src/plugins/pluginkit/kit.go:194-199`](../../src/plugins/pluginkit/kit.go#L194-L199)
- **Root Cause & Impact:**
  1. **Unbounded TOTP brute force**: `VerifyTOTP` has no per-challenge attempt counter or lockout and relies solely on Huma route rate limits, which `pluginkit.Kit.rateLimit` skips unless `AuthConfig.RateLimit.Enabled` is explicitly `true`.
  2. **2FA OTP never consumed**: `VerifyOTP` never deletes `2fa-otp-<key>`. When signed in with `TwoFactorEnabled == true`, the OTP remains valid for the full `Period`; when `!TwoFactorEnabled`, concurrent requests can race before `replaceSession` invalidates the session.
  3. **Stale `trust_device` cookies survive `Disable`**: `Disable` only deletes the verification row of the `trust_device` cookie sent on that single request, leaving other devices' `trust-device-*` records in the DB. Re-enabling 2FA later allows those older cookies to silently bypass 2FA.
  4. **`VerifyTOTP` setup token & partial failure**: `VerifyTOTP` calls `replaceSession` (revoking `p.session.Session.Token`) before calling `s.valid`, which returns the **revoked** `p.session.Session.Token` in the JSON body; if `s.repo.SetVerified` fails afterward, the user has `TwoFactorEnabled: true` while `row.Verified` remains `false`.

---

### HIGH-08: `org` Cross-Tenant Team Injection, Residual Team Access, & Legacy Admin Delete Bypass
- **Locations:**
  - [`src/plugins/org/services/serv.invite.org.go:132-145, 234-374`](../../src/plugins/org/services/serv.invite.org.go#L132-L374)
  - [`src/plugins/org/services/serv.team.go:433-472`](../../src/plugins/org/services/serv.team.go#L433-L472)
  - [`src/plugins/org/services/serv.member.org.go:142, 218`](../../src/plugins/org/services/serv.member.org.go#L106-L245)
  - [`src/plugins/org/services/serv.org.go:366-383`](../../src/plugins/org/services/serv.org.go#L366-L383)
- **Root Cause & Impact:**
  1. `InviteMember` never verifies that `*input.TeamID` belongs to `input.OrganizationID`; `AcceptInvitation` inserts a `TeamMember` for `*inv.TeamID` across tenant boundaries.
  2. `RemoveMember` and `LeaveOrganization` do not delete the user's `TeamMember` rows, and `SetActiveTeam` only checks `GetTeamMember(*teamID, userID)` without verifying active org membership or matching `team.OrganizationID`.
  3. In legacy permission mode (`!s.Config.BetterAuthMode()`), `isOrgAdmin` returns `true` for `OrgRoleAdmin` regardless of `resource`/`action`, allowing an `admin` calling `DeleteOrganization` to bypass the `owner`-only delete restriction.
  4. `AcceptInvitation` checks `inv.Status == Pending` and `MembershipLimit` outside `txManager.Transaction`, does not check `org.Status` or existing membership, and `UpdateInvitation` inside the TX does not constrain `status = 'pending'`, allowing concurrent double-acceptance and limit bypass. `RejectInvitation` and `CancelInvitation` likewise do not check `inv.Status == Pending` (and `RejectInvitation` does not check email or expiry at the service layer).

---

### HIGH-09: `passkey` Cross-Ceremony Challenge Confusion, Duplicate `CredentialID`, & Ignored `UserVerification`
- **Locations:**
  - [`src/plugins/passkey/services/passkey_service.go:46-50, 155-233`](../../src/plugins/passkey/services/passkey_service.go#L155-L233)
  - [`src/plugins/passkey/models/passkey.go:15`](../../src/plugins/passkey/models/passkey.go#L15)
  - [`src/plugins/passkey/services/webauthn.go:72, 137`](../../src/plugins/passkey/services/webauthn.go#L72-L137)
- **Root Cause & Impact:**
  1. `challengeData` does not tag ceremony type (`registration` vs `authentication`) and both flows share the same cookie/namespace. When `Registration.RequireSession == false`, an unauthenticated challenge from `AuthenticationOptions` (`UserData.ID = ""`) can be submitted to `VerifyRegistration`, bypassing `Registration.ResolveUser` and creating an orphaned `Passkey` with `UserID = ""`.
  2. `Passkey.CredentialID` uses a non-unique `index` and `VerifyRegistration` never checks `FindByCredentialID` before `Create`, violating WebAuthn §7.1 step 17 and enabling credential-collision DoS against existing passkey owners.
  3. `AuthenticationOptions` hardcodes `UserVerification: "preferred"` and `webauthn.go` hardcodes `verifyUser = false` in both registration and authentication, ignoring `AuthenticatorSelection.UserVerification: "required"`.

---

### HIGH-10: `social`, `generic-oauth`, & `jwt` Provider/Token Verification Flaws
- **Unbound `AccessToken` in ID-token sign-in/linking**: [`src/plugins/social/services/service.go:126-148`](../../src/plugins/social/services/service.go#L126-L148), [`generic.go:140-167`](../../src/plugins/social/providers/generic.go#L140-L167), [`facebook.go:92-160`](../../src/plugins/social/providers/facebook.go#L92-L160). Client-supplied `IDToken.AccessToken` is used to query `UserInfoEndpoint` without verifying `userinfo.sub == id_token.sub`.
- **Microsoft `iss` & email verification flaws**: [`src/plugins/social/providers/microsoft.go:81-92, 146-158`](../../src/plugins/social/providers/microsoft.go#L81-L158). `check.Issuers` is left `nil` for `"common"`, `"organizations"`, and `"consumers"`, skipping `iss` validation; `listContains` uses `strings.Contains(x, s)` for string-typed verified email claims instead of equality.
- **Missing `exp` / `aud` checks in OIDC & `jwt` plugin**: [`common.go:82-87`](../../src/plugins/social/providers/common.go#L82-L87) + [`jwks.go:165`](../../src/plugins/social/providers/jwks.go#L165) skip `aud` when `ClientID == ""` and omit `jwt.WithExpirationRequired()`; [`jwt_service.go:373-461`](../../src/plugins/jwt/services/jwt_service.go#L373-L461) accepts JWKs past `ExpiresAt + GracePeriod`, omits `jwt.WithExpirationRequired()`, and accepts empty `claims["sub"]`.
- **Soft-deleted user OAuth linking bypass**: [`src/plugins/social/services/link_account.go:266-287`](../../src/plugins/social/services/link_account.go#L266-L287). If an OAuth `Account` remains after `SoftDeleteUser` and a new user registers with that email, `findOAuthUser` returns the new `user` alongside the orphaned `acc`, taking the already-linked branch and bypassing all Step 2a linking checks (`EmailVerified`, `TrustedProviders`, `DisableImplicitLinking`).
- **Discord query parameter injection**: [`src/plugins/social/providers/discord.go:45-51`](../../src/plugins/social/providers/discord.go#L45-L51) interpolates `scopes` into the authorization URL without `url.QueryEscape`.
- **Wildcard `javascript:` origin match**: [`src/providers/origin/origin.go:68-76, 101-109`](../../src/providers/origin/origin.go#L68-L109) allows `*://host` patterns to match `javascript://host/...` URLs; also `IsTrusted` returns `false` for relative paths when `patterns` is empty.

---

### HIGH-11: `username` Validation Bypass on `displayUsername`-Only Sign-Up & Inverted `SignIn` Validation Order
- **Location:** [`src/plugins/username/services/service.go:123-283`](../../src/plugins/username/services/service.go#L123-L283) (and [`config.go:13-18`](../../src/plugins/username/config/config.go#L13-L18))
- **Root Cause & Impact:**
  1. On `POST /sign-up/email` with `displayUsername` set and `username` omitted, `OnUserInput` skips `checkUsername` and `FindByUsername`, then assigns `ev.User.Username` from `displayUsername`. `BeforeUserCreate` skips validation via `skipCreateValidation`, persisting invalid or colliding usernames.
  2. In `SignIn`, line 278 checks `s.cfg.ValidationOrder.Username == usernameconfig.PreNormalization` before normalizing—the inverse of `OnUserInput` and `validateUsername` (which normalize before validating on `PostNormalization`). `OnUserInput` for `/update-user` also calls `Normalize` and `NormalizeDisplay` twice.

---

## 3. Medium & Operational Bugs

1. **Fiber adapter folds multiple `Set-Cookie` headers into one comma-joined header**
   - [`adapters/fiber/fiber.go:16, 25`](../../adapters/fiber/fiber.go#L16-L25) wraps `humafiber.NewV2`, whose `AppendHeader` calls Fiber's `Ctx.Append` (joining headers with `", "`). Endpoints emitting multiple cookies (`SignOut`, `rememberMe: false`, `CookieCache`, impersonation, `access-token` sign-out) emit an invalid single `Set-Cookie` header on Fiber.

2. **Prefix/group mounting bypasses `SecurityMiddleware` origin check & `ResponseHooks`**
   - [`security_middleware.go:48, 73-79`](../../src/app/adapters/huma/security_middleware.go#L73-L79) and [`new_session_hooks.go:43`](../../src/app/adapters/huma/new_session_hooks.go#L43) match `ctx.URL().Path` against `BasePath`, failing when mounted with `NewWithPrefix` or `NewWithGroup` (e.g. `/v1/api/auth/...`).

3. **Non-`humago` adapter & header issues in `access-token`, `bearer`, and `jwt`**
   - `safeHumagoUnwrap` only unwraps `*humago.goContext` (`adapters/mux`), and `accessTokenContextWrapper` does not wrap `Header`/`EachHeader` to inject cookies, so Chi/Gin/Fiber handlers reading `Cookie` miss the session cookie under `access-token`.
   - [`bearer.plugin.go:346-349`](../../src/plugins/bearer/bearer.plugin.go#L346-L349), [`access-token-middleware.go:127-128`](../../src/plugins/access-token/access-token-middleware.go#L127-L128), and [`jwt.plugin.go:297-298`](../../src/plugins/jwt/jwt.plugin.go#L297-L298) read `ctx.Header("Access-Control-Expose-Headers")` (**request** header) and overwrite the **response** `Access-Control-Expose-Headers`.
   - [`bearerContextWrapper.Header`](../../src/plugins/bearer/bearer.plugin.go#L264-L274) skips injecting the bearer-resolved cookie when an existing session cookie (even expired/revoked) or substring match is present, causing `401` on valid `Authorization: Bearer` requests.

4. **`POST /organization/set-active-team` cannot unset `teamId: null` & `UpdatePatch` secondary-store bugs**
   - [`serv.team.go:451`](../../src/plugins/org/services/serv.team.go#L451) passes `SessionPatch{ActiveTeamID: nil}`, which [`ToMap`](../../src/config/session-config.go#L163-L165) and [`applyPatch`](../../src/app/services/session/manager.go#L471-L483) treat as unset (no-op). Passing `""` sets `&""` instead of `nil` (also true in `SetActiveOrganization`, which also fails to clear `ActiveTeamID`).
   - [`manager.go:499-524`](../../src/app/services/session/manager.go#L499-L524): `UpdatePatch` ignores `mgr.cache` errors and skips existence checks / `UpdatedAt` updates when `!storeInDB()`.

5. **Session & cookie lifecycle bugs**
   - [`session_routes.go:94-95`](../../src/app/adapters/huma/session_routes.go#L94-L95) passes hardcoded `false` instead of `dontRemember` to `SessionCookiesWithData` on session refresh, turning non-remembered sessions into persistent cookies.
   - [`manager.go:216-222`](../../src/app/services/session/manager.go#L216-L222): `Get` backfills `secStore` without calling `trackActive`, orphaning backfilled sessions from `RefreshUser` and `DeleteUserSessions`.
   - [`session-config.go:125`](../../src/config/session-config.go#L125) / [`manager.go:85-158`](../../src/app/services/session/manager.go#L85-L158): `Session.GoAuth.SingleSession` is never enforced in `Create`.
   - [`authenticator.go:58-95`](../../src/providers/authenticator/authenticator.go#L58-L95): `NewDefaultAuthenticator` hardcodes `"better-auth.session_token="` and skips HMAC cookie signature verification.
   - [`user.go:214-229`](../../src/app/services/auth/user.go#L214-L229): `DeleteUserCallback` omits an explicit `v.IsExpired()` check (relying solely on `ConsumeVerificationValue`).
   - [`user_routes.go:115-124`](../../src/app/adapters/huma/user_routes.go#L115-L124): `UpdateUser` converts `"name": null` to `""` while silently ignoring `"image": null`.

6. **In-memory storage, rate limiter, & IP resolution bugs**
   - [`storage.go:57-63, 114-119`](../../src/providers/sec-storage/memory/storage.go#L57-L119): `Get` and `Exists` drop `RLock` before acquiring `Lock` to delete expired entries, which can delete a concurrently written new value; `ttl <= 0` in `Set`/`Update` is treated as never-expiring.
   - [`ratelimit.go:119-125`](../../src/providers/ratelimit/ratelimit.go#L119-L125): in-memory limiter only evicts entries older than 24h when `len(l.mem) > 10000`, allowing unbounded memory growth for shorter windows—compounded by [`ClientIP`](../../src/app/adapters/huma/request.go#L74-L83) trusting `X-Forwarded-For` by default.

7. **Repository contract & concurrency bugs (`gormauth` & `memory`)**
   - [`user_repo.go:126-188`](../../src/app/repository/gormauth/user_repo.go#L126-L188): `UpdateUser` and `SoftDeleteUser` omit `.Where("deleted_at IS NULL")`; `UpdateUser` and `AccountRepo.UpdateAccount` ([`account_repo.go:79-92`](../../src/app/repository/gormauth/account_repo.go#L79-L92)) omit `RowsAffected == 0` checks and return raw `gorm.ErrRecordNotFound` instead of `loc_errors.NotFoundErr`. Hardcoded `"deleted_at IS NULL"` and `"value = ? AND identifier LIKE ? ESCAPE '!'"` also bypass `gormutil.Col` dynamic column mapping.
   - [`memory.go:311-330`](../../src/app/repository/memory/memory.go#L311-L330): `UpsertSession` drops `r.mu` before calling `CreateSession` (TOCTOU race) and returns the caller's input pointer; `UpdateUser` ([`memory.go:165-187`](../../src/app/repository/memory/memory.go#L165-L187)) does not enforce email uniqueness or non-emptiness.

8. **Configuration & remaining plugin operational bugs**
   - [`config-defaults.go:105-107`](../../src/config/config-defaults.go#L105-L107) + [`session-config.go:69-74`](../../src/config/session-config.go#L69-L74): `SetDefaults()` populates `RefreshCache.UpdateAge = MaxAge / 5` even when `RefreshCache.Enabled == false`, causing `IsRefreshEnabled()` to return `true`. Repeated `SetDefaults()` calls also preserve stale `cachedSecure` / `cachedCookieDomain`, and `Validate()` does not reject `MinPasswordLength > MaxPasswordLength` or non-HTTP `BaseURL` schemes.
   - **Admin**: [`serv.session.admin.go:96-116`](../../src/plugins/admin/services/serv.session.admin.go#L96-L116) panics on `&adminUser.ID` if `adminUser == nil`; `StopImpersonating` omits cookie-cache updates/expiry; `AdminService.CreateUser` drops `input.Data`; `admin.routes.go:17` overwrites `Session.GoAuth` with zero-value `p.sessionConf`.
   - **Org**: `getOrgRolesCached` ([`serv.org.go:856-899`](../../src/plugins/org/services/serv.org.go#L856-L899)) reads/writes L1 cache even when `CacheRoles == false`; `UpdateRoleBy` renames `OrganizationRole.Role` without updating `Member.Role`; `OrgHandler.DeleteOrg` passes `input.Body.OrganizationID` instead of `orgID`; `OrgPlugin` panics if `TxManager == nil`; `SetActiveOrg`/`SetActiveTeam`/`LeaveOrganization` pass `sessionID` to `sessionMgr.Get` when `StoreSessionInDatabase == false` and don't refresh/expire `session_data` cookie cache; `OrgRepo.DeleteOrg` leaves `Team`, `TeamMember`, and `OrganizationRole` orphaned when DB cascades are off.
   - **Access-Token**: [`serv.session.go:181-193`](../../src/plugins/access-token/services/serv.session.go#L181-L193) strips `.sig` even when `VerifyCookieValue` fails; [`jwt_managers.go:53, 201`](../../src/plugins/access-token/jwttoken/jwt_managers.go#L53) panics on `claims.ExpiresAt.Unix()` if `exp` is absent; `RegisterWithEmail` skips `BeforeUserCreate`.
   - **JWT**: [`jwt.plugin.go:142, 237-261`](../../src/plugins/jwt/jwt.plugin.go#L237-L261) ignores `ictx.Config.BasePath` unless `WithBasePath` is called; custom `JWT.Sign` skips default claim injection.
   - **Social / Generic-OAuth**: `social` `POST /callback/{id}` lacks `SkipOriginCheck: true` (breaking Apple `form_post`), `StateDatabase` ([`state.go:237-263`](../../src/plugins/social/services/state.go#L237-L263)) consumes state non-atomically, empty `username` in profile mapping causes unique index collisions; `generic-oauth` ([`service.go:138-215`](../../src/plugins/generic-oauth/services/service.go#L138-L215)) ignores `AccountLinking.Enabled == false`, leaves state unconsumed on provider errors, and has no `form_post` callback route.
   - **Phone-Number**: [`phone_number_service.go:203-219`](../../src/plugins/phone-number/services/phone_number_service.go#L203-L219) sends OTPs and reveals `ErrPhoneNumberNotVerified` before checking the password in `SignIn` when `RequireVerification` is enabled; empty `phoneNumber: ""` is accepted when `PhoneNumberValidator == nil`.

---

## 4. Lower-Severity & Edge-Case Bugs

- **Hook registry lock held across callbacks**: [`src/plugins/hooks.go:369-479`](../../src/plugins/hooks.go#L369-L479) holds `h.mu.RLock()` while executing external `HookService` and callback functions (deadlock risk if a callback triggers hook registration).
- **`multi-session` sign-out hook fires on 4xx**: [`src/plugins/multi-session/services/service.go:192-197`](../../src/plugins/multi-session/services/service.go#L192-L197) calls `s.onSignOut(hc)` for `/sign-out` without checking `hc.Status < 400`, revoking device sessions even when `/sign-out` fails CSRF/origin checks.
- **`anonymous` linking paths omit 2FA endpoints**: [`src/plugins/anonymous/services/service.go:28-31`](../../src/plugins/anonymous/services/service.go#L28-L31) omits `/two-factor/verify-totp`, `/two-factor/verify-otp`, and `/two-factor/verify-backup-code` from `linkPathPrefixes`.
- **`one-time-token` custom hash fallback**: [`src/plugins/one-time-token/services/service.go:79-89`](../../src/plugins/one-time-token/services/service.go#L79-L89) silently stores plaintext tokens when `StoreTokenCustom` has `Hash == nil`.
- **`two-factor` minor gaps**: [`totp.go:50-63`](../../src/plugins/two-factor/services/totp.go#L50-L63) has no TOTP replay prevention within the `±1` step window; `VerifyBackupCode` does not check `row.Verified` or `TwoFactorEnabled`; `RandomString` panics if `crypto/rand.Read` fails.
- **`email-otp` modulo bias**: [`email_otp_service.go:137-146`](../../src/plugins/email-otp/services/email_otp_service.go#L137-L146) uses `bytes[i] % 10` (slight bias toward `0`–`5`).
