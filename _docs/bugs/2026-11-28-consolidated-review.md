# Consolidated Bug Review: Verified Findings and New Issues

> **Date:** November 28, 2026
> **Target:** `github.com/better-go-auth/goauth` (commit `11b0115`)
> **Inputs reviewed:** [`2026-11-28-bug-and-security-audit.md`](2026-11-28-bug-and-security-audit.md) ("A"), [`2026-11-28-claude-review-report.md`](2026-11-28-claude-review-report.md) ("C"), and [`2026-11-28-report-comparison.md`](2026-11-28-report-comparison.md).
> **Method:** Every claim in A and C was re-checked against HEAD by reading the code. A fresh pass then covered the areas neither report reached: social/generic-oauth state, phone-number, org roles and invitations, admin hooks, access-token, jwt, bearer, rate limiter and the providers. The new Critical and High items were confirmed by reading the code a second time. Nothing was reproduced at runtime, except a standalone replica of the OAuth-state merge (finding N1).
> **Baseline:** `go vet ./...` is clean. `go test` over every package except `src/tests/compat` (which needs Node) passes.
>
> The fix order is in [`2026-11-28-fix-and-implementation-plan.md`](2026-11-28-fix-and-implementation-plan.md).

---

## 1. Corrections to the existing reports

Line numbers in both reports still match HEAD. None of the claims are stale.

### 1.1 Severity changes
| Item | Was | Now | Why |
| :--- | :--- | :--- | :--- |
| A CRIT-01 `UpdateMemberRole` service authz | Critical | **Low** (defense in depth) | The only caller, the Huma handler, already runs `RequireOrgOp`, checks that the target is in the org, and blocks owner demotion. The gap is reachable only through the public `OrgPlugin.Service()` Go API. The real HTTP problem is different; see **N3**. |
| A CRIT-02 2FA bypass in access-token `Login` | Critical | **Critical** (confirmed) | [`serv.auth.go:148-163`](../../src/plugins/access-token/services/serv.auth.go#L148-L163) issues JWTs straight after `SignInEmail`. `TriggerAfterSignIn` is called only from `auth_routes.go:111` and `pluginkit/kit.go:324`. |
| A HIGH-01 admin `UpdateUser` mass assignment | High | Medium-High | Exploiting it needs a custom role with `user:update` but without set-role, ban or set-email; the default admin role already has all of them. Also, the legitimate camelCase keys (`emailVerified`, `banReason`) are not column names, so real calls fail with a SQL error. |
| A HIGH-03.1 cookie cache ignores `ExpiresAt` | High | Low | Exposure is limited to `MaxAge` (5 min default). HIGH-03.2 (indefinite extension with `RefreshCache`) remains Medium-High. |
| A HIGH-04 `a.b.c` bearer bypass | High | Medium | No internal route uses `AuthenticateOptional`; only consumer routes are exposed. |
| A HIGH-05 admin revocation | High | High with secondary storage, Low without | Without secondary storage, `resolveLiveSessionByID` checks the DB on each request. |
| A HIGH-06 / C3 OTP replay | High | **Medium** | The attacker must already know the valid OTP. The result is duplicate sessions or racing writes, not account takeover. |
| A HIGH-07.2, .3, .4 (two-factor) | High | Low | .2: the sign-in challenge is consumed atomically in `valid()`. .4: returning the pre-rotation token matches better-auth on purpose. |
| A HIGH-08.3 legacy admin delete | High | Low | Reachable only through the Go API; the HTTP route is owner-only in legacy mode. |
| A HIGH-09.1 passkey ceremony confusion | High | Low | Only an orphan passkey with `UserID=""` results, which cannot sign anyone in. |
| A HIGH-10.a–e (OAuth validation) | High | Low to Medium | Facebook is checked via `debug_token` (that sub-claim is false). The Microsoft multi-tenant `iss` gap matches upstream. `aud` is skipped only when misconfigured. Soft-deleted orphan accounts are not produced by built-in delete paths. |
| A Medium 5b `Get` backfill without `trackActive` | Medium | **High** | It is more severe than described. Backfilled cache entries are not in the active index, so `DeleteUserSessions` (ban, password-reset revoke) misses them, and they stay valid from the cache until their TTL ends. This is the same revocation-bypass class as HIGH-02. |
| A Medium 2 prefix/group mount | Medium | Medium-High | It disables every ResponseHook (multi-session, anonymous, new-session hooks), not only the origin check. |
| C9 social pre-hijack | Medium | Low | `RequireLocalEmailVerified` defaults to `true` ([`social/config/config.go:61-63`](../../src/plugins/social/config/config.go#L61-L63)). It is exposed only when someone opts out. |
| C5 email-OTP `isNotFound` substring | Medium | Low | The unique email index stops a duplicate user. The effect is misleading errors or a silently skipped send. |

### 1.2 False claims (remove them from the backlog)
- **A HIGH-10.a (Facebook):** the token is bound to the app through `debug_token`, and `/me id` must equal the token user.
- **A HIGH-11.2 (username validation order):** the inverted order matches better-auth on purpose (comment at `username/services/service.go:274`).
- **A Medium 5e (`DeleteUserCallback` expiry):** both repos' `ConsumeVerificationValue` reject expired rows (`gormauth/verification_repo.go:97`, `memory.go:590`).
- **A Low (`RandomString` panic):** on Go 1.26 (`go.mod:3`), `crypto/rand.Read` never returns an error.
- **A Medium 5d (`NewDefaultAuthenticator`):** this is not an auth bypass. Signed cookies fail `IsToken`, so it fails closed. It does still skip secondary storage, which is a functional problem.

### 1.3 Still confirmed as stated
- **High:** A HIGH-02, HIGH-03.2, HIGH-07.1 (TOTP brute force under the default config, because `RateLimit.Enabled=false`).
- **Medium:** HIGH-08.1, 08.2, 08.4 (Medium); HIGH-09.2 (Medium-Low).
- **Medium list:** 1, 2, 3b, 3c, 4a, 4b, 5a, 5b, 5c, 5f, 6a, 6b, 7a and 8a, plus most of the 8.x plugin sub-items.
- **From C:** C1, C2, C4, C6, C7, C8, C10 and C11.

---

## 2. New findings (in neither report)

### Critical

**N1. Client `additionalData` can forge the OAuth state's `link`. This is account takeover.**
- **Where:** [`social/services/state.go:54-74`](../../src/plugins/social/services/state.go#L54-L74) (`marshal`) and [`:79-108`](../../src/plugins/social/services/state.go#L79-L108) (`parseStateData`). Reached from `social/services/service.go:91-97` and `generic-oauth/services/service.go:102-108`.
- **What's wrong:** `marshal` copies `AdditionalData` in first, then overlays only the fields that `json.Marshal(StateData)` emits. `Link`, `ErrorURL`, `NewUserURL` and `RequestSignUp` are `omitempty`, so when they are empty a client key with the same name survives. `parseStateData` then decodes it into the typed field. (better-auth's `{...additionalData, link: undefined}` is safe because the spread overwrites the key.)
- **Attack:**
  1. Call `POST /sign-in/social` (or `/sign-in/oauth2`) with `additionalData: {"link": {"userId": "<victim id>", "email": "<attacker provider email>"}}`.
  2. Complete OAuth in the attacker's own browser.
  3. `Callback` sees `state.Link` and creates the provider account for the victim's user ID (`social/services/service.go:470`, `generic-oauth/services/service.go:408`).
  4. The attacker now signs in as the victim. Generic-oauth's link path does not even require `emailVerified`.
- **Also:** `additionalData.errorURL` / `newUserURL` skip the `CheckURL` that the handlers apply to the `*CallbackURL` fields, which makes an open redirect.
- **Tests:** none cover `additionalData`.

### High

**N2. The access-token `HTTPMiddleware` ignores revocation.**
- **Where:** [`access-token.plugin.go:331-359`](../../src/plugins/access-token/access-token.plugin.go#L331-L359).
- **What's wrong:** it checks only the JWT signature, then sets `CtxClaims`. It skips the blacklist, `resolveLiveSessionByID` and the session-exists check, all of which the Huma middleware (`access-token-middleware.go:67`) performs.
- **Effect:** a signed-out, banned or revoked user keeps access for `AccessExpiresIn` (15 min) through org `HTTPAuthorize` and any app handler that reads `CtxClaims`.

**N3. Org admins can make themselves owner, two ways.**
- **`update-member-role`** ([`member.handlers.go:52-72`](../../src/plugins/org/adapters/huma/member.handlers.go#L52-L72)): the handler blocks only *demoting* an owner. Nothing stops a non-owner from assigning `owner`, and the role is not checked against the defined roles.
- **`InviteMember`** ([`serv.invite.org.go:19-145`](../../src/plugins/org/services/serv.invite.org.go#L19-L145)): it stores `input.Role` as given, so an admin can invite a second account of their own as `owner` and accept the invitation.
- **better-auth** returns `YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER` and `YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE` for these.
- **Effect:** the admin gains `organization:delete` and can remove the real owner.

### Medium

**N4. The admin ban hook lets sessions through on DB errors.** [`serv.admin.hooks.go:31-33`](../../src/plugins/admin/services/serv.admin.hooks.go#L31-L33): `if err != nil || user == nil || !user.Banned { return nil }`. A DB timeout during sign-in, OTP, OAuth or impersonation gives a banned user a session.

**N5. Phone-number sign-in OTP bypasses `AllowedAttempts`.**
- **Where:** [`phone_number_service.go:207-212`](../../src/plugins/phone-number/services/phone_number_service.go#L207-L212).
- **What's wrong:** with `RequireVerification`, the code is stored as a bare `code` without the `:0` suffix, and every sign-in call (no password check first) re-issues it, resetting the counter.
- **Effect:** an attacker who knows a phone number gets roughly `AllowedAttempts` guesses per sign-in call, with no lockout, and `/phone-number/verify` then signs them in.

**N6. Org owner checks compare `Role == "owner"` exactly.**
- **Where:** `member.handlers.go:64,95`, `serv.member.org.go:119,168,175,187`, `serv.role.go:516,553`.
- **What's wrong:** these ignore multi-role strings (`SplitRoles`) and `Config.CreatorRole`.
- **Effect:** an `"owner,admin"` member can be removed or demoted, a sole `"owner,member"` owner can leave and orphan the org, and real owners can be wrongly denied.

**N7. Org limit checks fail open and race.** In `serv.org.go:149`, `serv.invite.org.go:58,77,268`, `serv.team.go:197,289,304` and `serv.role.go:52,63`, every limit check sits inside `if err == nil { … }` and outside the transaction. A failed count, or concurrent requests, bypasses the Organization, Membership, Invitation, TeamMember and Role limits.

**N8. Discarded `CreateTeamMember` errors inside a transaction.** At [`serv.org.go:333`](../../src/plugins/org/services/serv.org.go#L333) and [`serv.invite.org.go:331`](../../src/plugins/org/services/serv.invite.org.go#L331), team membership is silently missing. On Postgres the failed statement aborts the transaction, so the commit fails with a confusing "current transaction is aborted".

**N9. The rate limiter holds one global mutex across store I/O and fails open.**
- **Where:** [`providers/ratelimit/ratelimit.go:57-130`](../../src/providers/ratelimit/ratelimit.go#L57-L130).
- **Effect:** a slow Redis serializes every rate-limited request. A Redis outage quietly disables every limit, including the only TOTP and OTP brute-force protection.

### Low
- **N10:** `TriggerSessionRevoked` and `TriggerUserDeleted` ([`hooks.go:401-463`](../../src/plugins/hooks.go#L401-L463)) stop at the first error. One failing HookService skips the access-token blacklist and cleanup in other plugins. This is latent today.
- **N11:** the jwt plugin builds the `Resolver` with a nil manager when the session manager is not a concrete `*sessionsvc.Manager` ([`jwt.plugin.go:248-252`](../../src/plugins/jwt/jwt.plugin.go#L248-L252)), which panics on `/token`.
- **N12:** admin `BanUser` and `RemoveUser` have no self-check (`serv.admin.go:199,228`); better-auth returns `YOU_CANNOT_BAN_YOURSELF`.
- **N13:** admin repo `ListUsers`, `SetUserRole`, `BanUser` and `UnbanUser` do not filter `deleted_at IS NULL`, so they act on soft-deleted users and fire ban hooks for tombstones.
- **N14:** `TriggerActiveOrgChanged` fires before the session update is checked (`serv.org.go:608-615`).
- **N15:** `pluginkit.ReplaceSession` (`kit.go:283-298`) drops `ActiveTeamID` and discards the old session's `Delete` error. The old pre-2FA session can survive silently.
- **N16:** bearer `finalizeHeaders` runs after the response is written (`bearer.plugin.go:351-357`), so it is dead code.
- **N17:** social and generic-oauth discard `UpdateAccount` errors on re-link (`social/services/service.go:466`, `generic-oauth/services/service.go:403`). The `StateDatabase` delete error is also ignored (`state.go:262`).
- **N18:** phone-number and username sign-in skip the dummy hash on some early-reject branches, which leaks via timing whether an account exists (`phone_number_service.go:199,215`, `username/services/service.go:296`).
- **N19:** anonymous emails use `idgen.GenerateID()`, which is predictable with serial or ulid ID formats (`anonymous/services/service.go:64-68`).
- **N20:** two-factor `Enable` on an already verified setup marks the brand-new, never-scanned secret `Verified=true` (`two-factor/services/service.go:399`). The user can be locked out if they never add the new secret to their app. This extends C2.

---

## 3. Improvements (not bugs)
1. **Duplicated helpers.**
   - `isNotFound` has 4 copies (one of them the buggy substring version), `validEmail` has 3, and `randomString` has 5 (idgen, two-factor, social, passkey, one-time-token).
   - Consolidate them into `idgen` / `pluginkit` / `autherr`.
2. **Duplicated `callbackLink`.** It exists in both social and generic-oauth, with different policies: generic-oauth drops the `emailVerified` and `LinkingEnabled` checks. Share one implementation.
3. **Org owner rules live in two places** (the handler and the service) with different rules. Move them into the service and use one `hasCreatorRole` helper built on `SplitRoles`.
4. **Rate limiting is off by default** (`RateLimit.Enabled=false`). better-auth enables it in production. Several findings (HIGH-07.1, C8, N5) depend on it, so consider defaulting it on when `BaseURL` is https.
5. **No tests on these security paths:**
   - OAuth state `additionalData` collisions.
   - The access-token `HTTPMiddleware` with a revoked session.
   - Org owner escalation through invite and update-role.
   - The fail-closed ban hook.
   - Revocation with `PreserveSessionInDatabase` or a backfilled cache.
   - The phone sign-in OTP attempt limit.
   - Rate-limiter behaviour when the store fails.
6. **Email sending is synchronous.** It blocks requests and creates timing oracles (C7). A background sender queue would fix both.
