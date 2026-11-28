package test

// Phase 4 regression tests (_docs/bugs/2026-11-28-fix-and-implementation-plan.md, items 4.1 and 4.2):
// the phone password-reset code is consumed atomically, and sign-in with RequireVerification checks the
// password before issuing a code, stores it as "code:0" and does not reset the attempt counter.

import (
	"net/http"
	"sync"
	"testing"

	"github.com/better-go-auth/goauth/src/models"
	phoneconfig "github.com/better-go-auth/goauth/src/plugins/phone-number/config"
	"github.com/better-go-auth/goauth/src/plugins/phone-number/services"
)

// runConcurrently starts n goroutines that wait on one barrier and then call fn(i) together.
func runConcurrently(n int, fn func(i int)) {
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer done.Done()
			ready.Done()
			<-start
			fn(i)
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()
}

// TestPhoneResetPassword_ConcurrentSameCodeAcceptedOnce: N parallel resets with the one valid code → exactly
// one succeeds (the code is consumed before the password changes). Run with -race.
func TestPhoneResetPassword_ConcurrentSameCodeAcceptedOnce(t *testing.T) {
	h := newHarness(t, phoneconfig.PhoneNumberConfig{})
	phone := "+15550004001"
	h.phoneUser(t, "reset-race@example.com", "password123", phone, true)
	expectOK(t, h.Post(t, "/api/auth/phone-number/request-password-reset", map[string]any{"phoneNumber": phone}))
	code := h.sms.resetCode(t, phone)

	// Step 1: fire the same code with different passwords at once
	const n = 8
	statuses := make([]int, n)
	runConcurrently(n, func(i int) {
		r := h.Post(t, "/api/auth/phone-number/reset-password", map[string]any{
			"phoneNumber": phone, "otp": code, "newPassword": "new-password-" + string(rune('a'+i)),
		})
		statuses[i] = r.Status
	})
	// Step 2: exactly one request was accepted
	ok := 0
	for _, s := range statuses {
		if s == http.StatusOK {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("one reset code must be accepted exactly once, got %d successes: %v", ok, statuses)
	}
	// Step 3: the code is gone
	if v := h.verification(t, services.PasswordResetIdentifier(phone)); v != nil {
		t.Fatalf("reset code must be consumed, row = %+v", v)
	}
}

// TestPhoneResetPassword_ShortPasswordKeepsCode: a valid code with a too-short password is not consumed
// (the length check runs before the atomic consume), so the user can retry with the same code.
func TestPhoneResetPassword_ShortPasswordKeepsCode(t *testing.T) {
	h := newHarness(t, phoneconfig.PhoneNumberConfig{})
	phone := "+15550004002"
	h.phoneUser(t, "reset-short@example.com", "password123", phone, true)
	expectOK(t, h.Post(t, "/api/auth/phone-number/request-password-reset", map[string]any{"phoneNumber": phone}))
	code := h.sms.resetCode(t, phone)
	expectError(t, h.Post(t, "/api/auth/phone-number/reset-password", map[string]any{"phoneNumber": phone, "otp": code, "newPassword": "short"}),
		http.StatusBadRequest, "PASSWORD_TOO_SHORT")
	expectOK(t, h.Post(t, "/api/auth/phone-number/reset-password", map[string]any{"phoneNumber": phone, "otp": code, "newPassword": "long-enough-password"}))
	expectOK(t, signIn(h, t, phone, "long-enough-password"))
}

// TestPhoneResetPassword_AttemptLimit: exactly AllowedAttempts wrong codes, then the correct code is refused.
func TestPhoneResetPassword_AttemptLimit(t *testing.T) {
	h := newHarness(t, phoneconfig.PhoneNumberConfig{})
	phone := "+15550004003"
	h.phoneUser(t, "reset-limit@example.com", "password123", phone, true)
	expectOK(t, h.Post(t, "/api/auth/phone-number/request-password-reset", map[string]any{"phoneNumber": phone}))
	code := h.sms.resetCode(t, phone)
	for i := 0; i < phoneconfig.DefaultAllowedAttempts; i++ {
		expectError(t, h.Post(t, "/api/auth/phone-number/reset-password", map[string]any{"phoneNumber": phone, "otp": "000000x", "newPassword": "new-password-1"}),
			http.StatusBadRequest, "INVALID_OTP")
	}
	expectError(t, h.Post(t, "/api/auth/phone-number/reset-password", map[string]any{"phoneNumber": phone, "otp": code, "newPassword": "new-password-1"}),
		http.StatusForbidden, "TOO_MANY_ATTEMPTS")
	expectOK(t, signIn(h, t, phone, "password123"))
}

// TestPhoneSignIn_WrongPasswordIssuesNoCode: with RequireVerification, an unverified number with a wrong
// password gets INVALID_PHONE_NUMBER_OR_PASSWORD and no SMS / verification row (N5).
func TestPhoneSignIn_WrongPasswordIssuesNoCode(t *testing.T) {
	h := newHarness(t, phoneconfig.PhoneNumberConfig{RequireVerification: true})
	phone := "+15550004004"
	h.phoneUser(t, "signin-nocode@example.com", "password123", phone, false)
	expectError(t, signIn(h, t, phone, "wrong-password"), http.StatusUnauthorized, "INVALID_PHONE_NUMBER_OR_PASSWORD")
	h.sms.mu.Lock()
	sent := h.sms.sent
	h.sms.mu.Unlock()
	if sent != 0 {
		t.Fatalf("a wrong password must not send a code, sent %d", sent)
	}
	if v := h.verification(t, phone); v != nil {
		t.Fatalf("a wrong password must not store a code, row = %+v", v)
	}
}

// TestPhoneSignIn_RepeatedSignInDoesNotResetCounter: repeated sign-ins resend the same "code:n" without
// resetting n, so the lockout still triggers after AllowedAttempts wrong codes in total (N5).
func TestPhoneSignIn_RepeatedSignInDoesNotResetCounter(t *testing.T) {
	h := newHarness(t, phoneconfig.PhoneNumberConfig{RequireVerification: true})
	phone := "+15550004005"
	h.phoneUser(t, "signin-counter@example.com", "password123", phone, false)
	verify := func(code string) *responseT {
		return h.Post(t, "/api/auth/phone-number/verify", map[string]any{"phoneNumber": phone, "code": code, "disableSession": true})
	}
	// Step 1: first sign-in issues "code:0"
	expectError(t, signIn(h, t, phone, "password123"), http.StatusUnauthorized, "PHONE_NUMBER_NOT_VERIFIED")
	code := h.sms.code(t, phone)
	if v := h.verification(t, phone); v == nil || v.Value != code+":0" {
		t.Fatalf("stored value = %+v, want %q", v, code+":0")
	}
	// Step 2: wrong guesses interleaved with sign-ins; the counter keeps growing
	for i := 1; i <= phoneconfig.DefaultAllowedAttempts; i++ {
		expectError(t, verify("x"), http.StatusBadRequest, "INVALID_OTP")
		if i == phoneconfig.DefaultAllowedAttempts {
			break // a locked-out code is replaced by the next sign-in, see Step 4
		}
		expectError(t, signIn(h, t, phone, "password123"), http.StatusUnauthorized, "PHONE_NUMBER_NOT_VERIFIED")
		if got := h.sms.code(t, phone); got != code {
			t.Fatalf("sign-in %d rotated the live code", i)
		}
	}
	// Step 3: the correct code is now refused
	expectError(t, verify(code), http.StatusForbidden, "TOO_MANY_ATTEMPTS")
	var u models.User
	if err := h.DB.Where("phone_number = ?", phone).Take(&u).Error; err != nil {
		t.Fatal(err)
	}
	if u.PhoneNumberVerified {
		t.Fatal("number must stay unverified after the lockout")
	}
	// Step 4: once the locked code is gone, a sign-in with the password issues a fresh one
	expectError(t, signIn(h, t, phone, "password123"), http.StatusUnauthorized, "PHONE_NUMBER_NOT_VERIFIED")
	fresh := h.sms.code(t, phone)
	expectOK(t, verify(fresh))
}

// TestPhoneSignIn_VerifyLocksOut: exactly AllowedAttempts wrong codes on the sign-in code, then the
// correct code is refused (the old bare code never locked out).
func TestPhoneSignIn_VerifyLocksOut(t *testing.T) {
	h := newHarness(t, phoneconfig.PhoneNumberConfig{RequireVerification: true})
	phone := "+15550004006"
	h.phoneUser(t, "signin-lock@example.com", "password123", phone, false)
	expectError(t, signIn(h, t, phone, "password123"), http.StatusUnauthorized, "PHONE_NUMBER_NOT_VERIFIED")
	code := h.sms.code(t, phone)
	for i := 0; i < phoneconfig.DefaultAllowedAttempts; i++ {
		expectError(t, h.Post(t, "/api/auth/phone-number/verify", map[string]any{"phoneNumber": phone, "code": "x", "disableSession": true}),
			http.StatusBadRequest, "INVALID_OTP")
	}
	expectError(t, h.Post(t, "/api/auth/phone-number/verify", map[string]any{"phoneNumber": phone, "code": code, "disableSession": true}),
		http.StatusForbidden, "TOO_MANY_ATTEMPTS")
}

// TestPhoneVerify_ConcurrentWrongGuessesBounded: parallel wrong guesses never exceed AllowedAttempts
// (guard: the counter was already a compare-and-swap before Phase 4).
func TestPhoneVerify_ConcurrentWrongGuessesBounded(t *testing.T) {
	h := newHarness(t, phoneconfig.PhoneNumberConfig{})
	phone := "+15550004007"
	expectOK(t, h.Post(t, "/api/auth/phone-number/send-otp", map[string]any{"phoneNumber": phone}))
	code := h.sms.code(t, phone)
	runConcurrently(10, func(int) {
		h.Post(t, "/api/auth/phone-number/verify", map[string]any{"phoneNumber": phone, "code": "x", "disableSession": true})
	})
	r := h.Post(t, "/api/auth/phone-number/verify", map[string]any{"phoneNumber": phone, "code": code, "disableSession": true})
	if r.Status == http.StatusOK {
		t.Fatalf("correct code accepted after 10 parallel wrong guesses: %s", r.Body)
	}
}
