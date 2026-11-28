# Comparison: Claude Review vs Existing Audit

Compares [`2026-11-28-claude-review-report.md`](2026-11-28-claude-review-report.md) (this review, 11 numbered items) against the existing [`2026-11-28-bug-and-security-audit.md`](2026-11-28-bug-and-security-audit.md) (2 Critical, 11 High, 16 Medium, 6 Low).

The older [`_docs/audit/vulnerability-and-bug-audit.md`](../audit/vulnerability-and-bug-audit.md) (October 19) is its predecessor. The existing report says all of that file's open items were patched. Its OTP brute-force finding (VULN-01) is consistent with what I saw: `verifyOTPAttempt` now keeps an attempt counter.

## Confidence notes
- I read the code behind the overlapping findings (A below) and agree with them.
- I did **not** verify the existing report's findings outside those overlaps (org, access-token, admin, passkey, jwt, adapters, repos). Treat them as unverified by me.
- The existing report states it ran `go test` and `go test -race`. I only ran `go vet`.

## A. Found by both

| Topic | This review | Existing audit | Difference |
| :--- | :--- | :--- | :--- |
| Revoked session resurrected with `PreserveSessionInDatabase` | #1 | HIGH-02 | Same root cause. Existing also notes `List` shows preserved revoked sessions. |
| Email-OTP replay (non-atomic consume) | #3 | HIGH-06 | Same lines. Existing also covers `ChangeEmail` and phone-number `ResetPassword`, and notes vetoed hooks leave the OTP unconsumed. I rated it medium, they rated it high. |
| TOTP brute force / replay | #8 | HIGH-07.1, Low list | Existing identifies why: route rate limits are skipped unless `RateLimit.Enabled` is true. |
| `UpdatePatch` cannot clear a field | #11 | Medium 4 | Existing adds the `set-active-team` null case and `UpdatePatch` cache-error handling. |
| Email-OTP modulo bias | #11 | Low list | Identical. |

## B. Only in this review

| # | Finding | Why it matters |
| :--- | :--- | :--- |
| 2 | Two-factor `Enable` writes `TwoFactorEnabled=true` before the secret row exists | Lockout on a failed write. The existing HIGH-07.4 is a different partial-failure case (`VerifyTOTP`). |
| 4 | `Manager.Get` swallows DB errors when loading the user | Transient outage looks like logout. |
| 5 | Email-OTP `isNotFound` matches the substring "not found" | Can create duplicate users or drop emails on unrelated DB errors. |
| 6 | Email-OTP `rlBuckets` map never pruned, per-process lock | Memory growth, undercounting across instances. The existing report covers the general limiter's growth (`ratelimit.go`), not this one. |
| 7 | Email-send timing reveals account existence (send-verification, password reset, sign-up) | Defeats the existing constant-time and anti-enumeration measures. |
| 9 | Social linking pre-hijack of an unverified local account | Account takeover path. The existing report's `link_account.go` finding is the soft-deleted-user case, which is different. |
| 10 | Impersonation default of 7 days, and `ShouldRefresh` ignoring per-session lifetime | Long-lived impersonation sessions. |
| 11 | Email-OTP `ResetPassword` hashes before checking OTP; magic-link marks `EmailVerified` locally on DB failure; core `ResetPassword` burns the token before the transaction | Minor correctness and DoS items. |

## C. Only in the existing audit

These are all in areas I did not read, so absence from my report says nothing about them.

- **Critical:** org `UpdateMemberRole` without authz (CRIT-01); 2FA bypass through access-token `POST /login` (CRIT-02).
- **High:**
  - HIGH-01: admin `UpdateUser` mass assignment.
  - HIGH-03: cookie cache ignores `Session.ExpiresAt`.
  - HIGH-04: `AuthenticateOptional` `a.b.c` bypass.
  - HIGH-05: admin session revocation skips the manager and hooks.
  - HIGH-08: org cross-tenant team injection and invitation races.
  - HIGH-09: passkey challenge confusion and duplicate credentials.
  - HIGH-10: OAuth/OIDC/JWT validation gaps.
  - HIGH-11: username validation bypass.
- **Medium and Low:**
  - Adapters: Fiber cookie folding, prefix mounting bypassing origin checks, CORS header clobbering.
  - Sessions: `dontRemember` lost on refresh, `Get` backfill missing `trackActive`, `SingleSession` unimplemented, unsigned default authenticator cookie.
  - Infrastructure: `X-Forwarded-For` trust, memory store races, repo contract gaps, config default bugs, hook lock held across callbacks, and others.

## D. Takeaways
- The two reports agree on the session-manager and email-OTP core, which raises confidence in those findings.
- The existing report is broader, because it covers plugins and adapters I skipped.
- This review adds issues in flows the existing report skips: timing enumeration, social-link pre-hijack, 2FA enable ordering, and DB-error handling in `Get`.
- Suggested fix order: #1 / HIGH-02 first (revocation is a core guarantee), then OTP atomic consume (#3 / HIGH-06), then the existing CRIT-01 and CRIT-02 once someone confirms them.
