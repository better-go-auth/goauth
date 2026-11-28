# Fix Checklist

> Tracks [`2026-11-28-fix-and-implementation-plan.md`](2026-11-28-fix-and-implementation-plan.md). Finding IDs refer to [`2026-11-28-consolidated-review.md`](2026-11-28-consolidated-review.md).
> Each phase is one commit on branch `fix/security-audit-phases`, stacked in phase order.
> An item is ticked only when the fix is in, its regression tests pass, and `go test` (minus `src/tests/compat`) and `go test -race` on the touched packages pass.
> If an item was already done by an earlier phase, it is marked "done in phase N" instead of being implemented twice.
> **Tests** names the test functions added for the item.

## Phase 0: Preparation
- [x] 0.1 Shared security test helpers (secondary storage plus preserve, 2FA user, org with roles, fake OAuth provider). Tests: `TestSecurityEnv_StorageModes` (db-only, secondary-only, db+secondary, db+secondary+preserve), `TestSecurityEnv_TwoFactorUser`, `TestSecurityEnv_OrgWithRoles`, `TestSecurityEnv_FakeOAuth` (src/tests/helpers/security_test.go)
- [x] 0.2 One `isNotFound` / `validEmail` / random-string implementation; remove the email-OTP substring `isNotFound` (C5). Tests: `TestIsNotFound` (src/common/autherr/not_found_test.go), `TestIsNotFound_NoSubstringMatch` (src/plugins/email-otp/services/not_found_test.go), `TestValidEmail` (src/common/util/email_test.go), `TestRandomStringFrom`, `TestRandomStringFrom_BadAlphabetPanics` (src/providers/idgen/idgen_test.go)

## Phase 1: Critical
- [x] 1.1 (N1) OAuth state `additionalData` cannot set `link`, `errorURL`, `newUserURL` or other state keys; redirect URLs are re-checked at callback. Tests: `TestStateMarshal_ReservedKeysFromAdditionalDataAreIgnored`, `TestStateMarshal_LinkFlowKeepsServerLink`, `TestStateMarshal_ServerURLsWinOverAdditionalData`, `TestStateParse_CaseVariantKeysDoNotFillTypedFields`, `TestStateMarshal_LegitAdditionalDataRoundTrips`, `TestStateMarshal_LegitPayloadShape`, `TestParseStateData_Validation` (src/plugins/social/services/state_test.go); `TestOAuthState_AdditionalDataLinkCannotTakeOverAccount`, `TestOAuthState_ReservedKeysInAdditionalData`, `TestOAuthState_AdditionalDataErrorURLDoesNotRedirectOffOrigin`, `TestOAuthState_AdditionalDataNewUserURLDoesNotRedirectOffOrigin`, `TestOAuthState_LegitURLsStillWork`, `TestOAuthState_LinkSocialForgedLinkIgnored`, `TestOAuthState_CallbackRechecksStoredURLs` (src/tests/security/oauth_state_test.go); `TestStateInjection_LinkCannotTakeOverAccount`, `TestStateInjection_ReservedKeys`, `TestStateInjection_ErrorURLDoesNotRedirectOffOrigin`, `TestStateInjection_NewUserURLDoesNotRedirectOffOrigin`, `TestStateInjection_LinkFlowStillLinksSessionUser` (src/plugins/generic-oauth/test/state_injection_test.go)
- [x] 1.2 (A CRIT-02) access-token `Login` runs `AfterSignIn`, so 2FA is enforced; `SessionMeta` is filled. Tests: `TestAccessTokenLogin_TwoFactorUserGetsChallengeNotTokens` (all 4 storage modes), `TestAccessTokenLogin_NonTwoFactorUserGetsTokensWithMeta` (all 4 storage modes), `TestAccessTokenLogin_TrustedDeviceGetsTokensAndRotatedCookie`, `TestAccessTokenLogin_InterceptorErrorFailsClosed`, `TestAccessTokenLogin_ServiceReturnsChallenge` (src/tests/security/access_token_login_test.go)
- [x] 1.3 (N2) access-token `HTTPMiddleware` checks the blacklist and live session. Tests: `TestHTTPMiddleware_RejectsRevokedSessions`, `TestHTTPMiddleware_RejectsMalformedTokens`, `TestHTTPMiddleware_ParityAcrossStorageModes`, `TestHTTPMiddleware_ContextValues` (src/tests/security/access_token_middleware_test.go)

## Phase 2: Revocation and session integrity
- [x] 2.1 (A HIGH-02 / C1) No DB fallback with `PreserveSessionInDatabase` plus secondary storage (`Get` and `List`; without preserve the DB fallback stays for cache evictions). Tests: `TestPreserveSessionInDatabase_RevokedSessionIsNotResurrected`, `TestStoreInDatabaseWithoutPreserve_CacheEvictionFallsBack` (src/app/services/session/manager_revocation_test.go); `TestRevocationMatrix` (db+secondary+preserve column, src/tests/security/revocation_matrix_test.go)
- [x] 2.2 (A Medium 5b) `Get` backfill calls `trackActive`; `DeleteUserSessions` also deletes the cache entries of every DB row. Tests: `TestGetBackfill_IsTrackedAndRevokedByDeleteUserSessions`, `TestDeleteUserSessions_RemovesUntrackedCacheEntries` (src/app/services/session/manager_revocation_test.go)
- [x] 2.3 (C4) `Get` returns DB errors instead of "no session"; cookies are not cleared on 5xx. Tests: `TestGet_UserLookupErrorIsReturned` (src/app/services/session/manager_revocation_test.go), `TestGetSession_DBErrorIs5xxAndKeepsCookies` (src/tests/security/session_integrity_test.go)
- [x] 2.4 (A HIGH-05) Admin revoke goes through `sessionMgr.Delete` (id resolved to token first); secondary storage is wired; `DeleteUserSessions` fires `SessionRevoked` per session. Tests: `TestAdminRevokeUserSession_GoesThroughSessionManager` (src/tests/security/session_integrity_test.go), `TestDeleteUserSessions_FiresSessionRevokedPerSession` (src/app/services/session/manager_revocation_test.go), `TestRevocationMatrix` (admin rows)
- [x] 2.5 (N4) The admin ban hook fails closed on DB errors (not-found users still pass). Tests: `TestBeforeSessionCreate_BanCheck` (src/plugins/admin/services/hooks_ban_test.go)
- [x] 2.6 (A HIGH-03) Cookie cache respects `Session.ExpiresAt` (read rejected, expiry and Max-Age capped); RefreshCache re-validates through the session manager instead of re-issuing statelessly. Tests: `TestCookieCache_RejectsPayloadOfExpiredSession`, `TestCookieCache_ExpiryIsCappedAtSessionExpiry`, `TestCookieCache_RefreshWindowUsesClock` (src/providers/cookies/cookie_cache_expiry_test.go), `TestCookieCache_ExpiredSessionIsRejectedAndNeverRefreshedPastExpiry` (src/tests/security/session_integrity_test.go), `TestRevocationMatrix` (cookie cache column)
- [x] 2.7 (N15) `ReplaceSession` copies `ActiveTeamID` and returns the `Delete` error (undoing the replacement). Tests: `TestReplaceSession_CopiesActiveTeamAndOrg`, `TestReplaceSession_ReturnsDeleteError` (src/plugins/pluginkit/replace_session_test.go), `TestCreate_CarriesActiveTeamID` (src/app/services/session/manager_revocation_test.go)
- [x] 2.8 (N10) `TriggerSessionRevoked` / `TriggerUserDeleted` run every hook and join the errors. Tests: `TestTriggerSessionRevoked_RunsAllHooksAndJoinsErrors`, `TestTriggerUserDeleted_RunsAllHooksAndJoinsErrors` (src/plugins/hooks_join_test.go)
- [x] 2.9 (A Medium 5a) Refresh keeps `dontRemember`. Tests: `TestGetSession_DontRememberKeepsBrowserSessionCookies` (src/tests/security/session_integrity_test.go; guard only: get-session never slides dont_remember sessions, so the old hard-coded `false` was unreachable over HTTP and this test also passes on the pre-fix code)
- [x] 2.10 (C10) Impersonation defaults to 1h; impersonation sessions are not refreshed. Tests: `TestShouldRefresh_SkipsImpersonationSessions` (src/app/services/session/manager_revocation_test.go), `TestImpersonation_DefaultsToOneHourAndIsNotExtended` (src/tests/security/session_integrity_test.go)
- [x] 2.11 (found in Phase 1) access-token refresh tokens and access JWTs work with secondary storage only (sessions resolved through the session manager in every layout); Phase 1 skips removed. Tests: `TestAccessToken_RefreshAndJWTInEveryStorageLayout` (src/tests/security/session_integrity_test.go); `TestHTTPMiddleware_RejectsRevokedSessions`, `TestAccessTokenLogin_TwoFactorUserGetsChallengeNotTokens`, `TestAccessTokenLogin_NonTwoFactorUserGetsTokensWithMeta` now run every step in all 4 layouts; `TestRevocationMatrix` (access JWT probe)

## Phase 3: Org authorization
- [ ] 3.1 (N3) Creator-role guard on update-member-role and invite; role existence check. Tests:
- [ ] 3.2 (A CRIT-01) Service-level checks in `UpdateMemberRole`. Tests:
- [ ] 3.3 (N6) `hasRole` helper via `SplitRoles` and `CreatorRole` everywhere. Tests:
- [ ] 3.4 (A HIGH-08.1/.2) Team belongs to org; team rows removed on leave or remove; `SetActiveTeam` checks membership. Tests:
- [ ] 3.5 (A HIGH-08.4, N7) Atomic accept; unique member index; limit counts fail closed inside the transaction. Tests:
- [ ] 3.6 (N8) `CreateTeamMember` errors are returned. Tests:
- [ ] 3.7 Org functional bugs (DeleteOrg ID, delete cascade, token vs ID, L1 cache gate, role rename, N14 hook order). Tests:

## Phase 4: OTP, 2FA and brute force
- [ ] 4.1 (A HIGH-06 / C3) Atomic OTP consume (email-OTP and phone-number reset). Tests:
- [ ] 4.2 (N5) Phone sign-in checks the password first, stores `code:0`, and reuses an unexpired code. Tests:
- [ ] 4.3 (A HIGH-07.1, C8) Attempt counter on the 2FA challenge; TOTP replay protection. Tests:
- [ ] 4.4 (C2, N20, A HIGH-07.3) 2FA `Enable` write order and `Verified` reset; `Disable` clears all trusted devices. Tests:
- [ ] 4.5 (N9, C6) Rate limiters: per-key and atomic, fail closed, prune buckets. Tests:
- [ ] 4.6 (C11b, A Low) Email-OTP reset hashes after verification; unbiased digits. Tests:

## Phase 5: Admin, OAuth and adapters
- [ ] 5.1 (A HIGH-01) Admin `UpdateUser` allowlist; sessions refreshed when role or ban changes. Tests:
- [ ] 5.2 (N12, N13) Ban and remove self-check; soft-delete filter in the admin repo. Tests:
- [ ] 5.3 (N17, A §3.8) Shared `callbackLink`; `LinkingEnabled` in generic-oauth; errors returned; atomic database state. Tests:
- [ ] 5.4 (A HIGH-10) `exp` required; non-empty `sub`; JWK grace; userinfo `sub` match; scheme-restricted wildcards; escaped Discord scopes. Tests:
- [ ] 5.5 (A Medium 1–3) Fiber Set-Cookie; operation-path matching; Expose-Headers append; bearer replaces a stale cookie. Tests:
- [ ] 5.6 (A HIGH-04) `AuthenticateOptional` requires claims; revocation check restored; Bearer scheme enforced. Tests:
- [ ] 5.7 (N11) jwt `Resolver` uses the interface. Tests:

## Phase 6: Hardening
- [ ] 6.1 (C7, N18) Async email sending; dummy hash on early-reject branches. Tests:
- [ ] 6.2 (A HIGH-09) Passkey ceremony tag, unique credential ID, user verification. Tests:
- [ ] 6.3 (A HIGH-11.1) Username derived from `displayUsername` is validated. Tests:
- [ ] 6.4 (A §3.8a) Config defaults and validation. Tests:
- [ ] 6.5 (A §3.7) Repo not-found and soft-delete contract; memory email uniqueness. Tests:
- [ ] 6.6 Remaining Low items (SingleSession, bearer `finalizeHeaders`, anonymous email, one-time-token init, hook snapshot, multi-session status, magic-link). Tests:

## Final
- [ ] `go vet ./...` clean
- [ ] `go test ./...` (minus `src/tests/compat`) passes
- [ ] `go test -race ./src/...` passes
- [ ] `src/tests/compat` (Node) passes, or the failure is recorded as environment-only

## Known limitations (left open on purpose)
- Phase 2: admin `revoke-user-session` **by session id** (a goauth-only form; better-auth takes `sessionToken`) cannot find the session with secondary-storage-only sessions, because there is no DB row to map the id to a token. The request reports success but the session survives. Revoking by `sessionToken` works in every layout. Skipped cell: `TestRevocationMatrix` "admin revoke by id / secondary-only".
