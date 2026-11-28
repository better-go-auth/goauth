# Claude Code Review: Bugs and Bad Logic

> **Date:** November 28, 2026
> **Target:** `github.com/better-go-auth/goauth` (commit `11b0115`)
> **Method:** Manual code reading only. `go vet ./...` was run and printed only a sqlite3 C compiler warning. Tests and race detector were **not** run, and none of these findings were reproduced at runtime.
> **Files read:** session manager and its secondary-storage helpers, core sign-in/sign-up, email verification and change-email, password reset/change, email-OTP service, two-factor service, magic-link service, social `link_account.go`, the GORM verification repo.
> **Not reviewed:** org, passkey, jwt, admin (beyond one config line), phone-number, username, generic-oauth, access-token, bearer, router adapters.

---

## Real bugs

### 1. Revoked sessions come back when `PreserveSessionInDatabase` is on with secondary storage
- [`manager.go:351`](../../src/app/services/session/manager.go#L351) and [`manager.go:385`](../../src/app/services/session/manager.go#L385): `Delete` and `DeleteUserSessions` clear the cache but leave the DB row.
- [`manager.go:182`](../../src/app/services/session/manager.go#L182): `Get` falls back to the DB on a cache miss, finds the still-valid row, and re-caches it.
- **Effect:** sign-out, ban (the admin hook calls `DeleteUserSessions`) and revoke-on-password-reset all fail to revoke. Worst finding.

### 2. Two-factor `Enable` with `SkipVerificationOnEnable` can lock the user out
[`service.go:379`](../../src/plugins/two-factor/services/service.go#L379) sets `TwoFactorEnabled=true` and swaps the session **before** the secret row is written at line 390. If that write fails, the user has 2FA enabled but no secret, and sign-in returns a challenge with no usable method.

### 3. Email-OTP codes can be used twice by concurrent requests
[`email_otp_service.go:655`](../../src/plugins/email-otp/services/email_otp_service.go#L655), [`:722`](../../src/plugins/email-otp/services/email_otp_service.go#L722) and [`:842`](../../src/plugins/email-otp/services/email_otp_service.go#L842) pass `consumeOnSuccess=false` and delete the code later. The compare-and-swap consume path at line 439 exists but is never used. Two parallel requests with a correct code both succeed (two sessions, or two password resets).

### 4. A database error while loading the user signs the caller out
[`manager.go:208`](../../src/app/services/session/manager.go#L208) returns `nil, nil` for `err != nil || user == nil`. A transient DB error looks like "no session", and the caller's cookie may be cleared.

### 5. `isNotFound` in email-OTP matches any error containing "not found"
[`email_otp_service.go:157`](../../src/plugins/email-otp/services/email_otp_service.go#L157). A "column not found" DB error is treated as a missing user. In OTP sign-in this can create a duplicate user or silently skip sending the email.

### 6. Email-OTP rate limiting leaks memory and races across instances
- `rlBuckets` ([`:526`](../../src/plugins/email-otp/services/email_otp_service.go#L526)) is never pruned, so it grows with every distinct client key.
- The secondary-storage path does get-then-set under a per-process lock only, so multiple instances undercount.
- The lock is held during network calls to the store.

---

## Weak logic and security

### 7. Timing leaks account existence
These endpoints do the email send inline for real users but skip it for unknown ones: send-verification-email ([`core.verification.go:131`](../../src/app/services/auth/core.verification.go#L131)), request-password-reset ([`password.go:72`](../../src/app/services/auth/password.go#L72)), and sign-up with `requireVerification` ([`core.sign.go:149`](../../src/app/services/auth/core.sign.go#L149)). The 500ms floor only works if the send is faster than that, which SMTP often is not. In send-verification-email, a sender failure also errors only for real unverified users.

### 8. No TOTP attempt limit or replay protection
`VerifyTOTP` ([`service.go:514`](../../src/plugins/two-factor/services/service.go#L514)) has no attempt counter, and the same code works for its whole ±1 step window. Backup-code verification has no attempt limit either. This relies entirely on an external rate limiter.

### 9. Social linking and pre-hijack
[`link_account.go:308`](../../src/plugins/social/services/link_account.go#L308): an unverified local account created by an attacker is linked to the provider account and then marked `EmailVerified=true`. The attacker's password stays valid. Only `RequireLocalEmailVerified` prevents this.

### 10. Admin impersonation sessions last 7 days by default
[`admin/config/config.go:61`](../../src/plugins/admin/config/config.go#L61). `ShouldRefresh` ([`manager.go:236`](../../src/app/services/session/manager.go#L236)) also assumes `conf.ExpiresIn`, so a shorter custom lifetime would be extended to the full duration on first refresh.

### 11. Smaller issues
- `UpdatePatch` ([`manager.go:471`](../../src/app/services/session/manager.go#L471)) treats `nil` as "no change", so `ActiveOrganizationID` cannot be cleared.
- Email-OTP `ResetPassword` hashes the password before checking the OTP (CPU-cost DoS vector).
- `generateNumericCode` has slight modulo bias.
- Magic-link [`:260`](../../src/plugins/magic-link/services/magic_link_service.go#L260) sets `EmailVerified=true` locally even when the DB update failed.
- Core `ResetPassword` burns the token before the transaction, so a failed update forces a new request.
