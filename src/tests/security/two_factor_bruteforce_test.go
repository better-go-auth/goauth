package security

// Phase 4 two-factor regression tests (_docs/bugs/2026-11-28-fix-and-implementation-plan.md):
//   - 4.3 (A HIGH-07.1, C8): wrong TOTP / backup / OTP codes exhaust the pending sign-in (its two_factor
//     cookie stops working), and an accepted TOTP time step can't be replayed;
//   - 4.4 (C2, N20, A HIGH-07.3): enable writes the secret before turning 2FA on, a re-enable never carries
//     Verified=true to the new secret, and disable revokes the trusted devices of every browser.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/models"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
	tfmodels "github.com/better-go-auth/goauth/src/plugins/two-factor/models"
	tfrepo "github.com/better-go-auth/goauth/src/plugins/two-factor/repository"
	tfservices "github.com/better-go-auth/goauth/src/plugins/two-factor/services"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// tfOTPBox captures two-factor OTPs per email.
type tfOTPBox struct {
	mu   sync.Mutex
	last map[string]string
}

func (b *tfOTPBox) send(_ context.Context, d tfconfig.SendOTPData, _ *http.Request) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last[d.User.Email] = d.OTP
	return nil
}

func (b *tfOTPBox) get(email string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.last[email]
}

// failingTFRepo wraps the two-factor repository and can fail Create.
type failingTFRepo struct {
	tfrepo.ITwoFactorRepo
	failCreate atomic.Bool
}

func (r *failingTFRepo) Create(ctx context.Context, row *tfmodels.TwoFactor) error {
	if r.failCreate.Load() {
		return errors.New("injected: twoFactor create failed")
	}
	return r.ITwoFactorRepo.Create(ctx, row)
}

// newTwoFactorEnv starts a server with the two-factor plugin (OTP method on) and returns its OTP box.
func newTwoFactorEnv(t *testing.T, cfg tfconfig.Config, repo *failingTFRepo) (*helpers.SecurityEnv, *tfOTPBox) {
	t.Helper()
	box := &tfOTPBox{last: map[string]string{}}
	cfg.OTPOptions.SendOTP = box.send
	opts := helpers.SecurityEnvOptions{TwoFactor: &cfg}
	if repo != nil {
		opts.TwoFactorRepo = func(inner tfrepo.ITwoFactorRepo) tfrepo.ITwoFactorRepo {
			repo.ITwoFactorRepo = inner
			return repo
		}
	}
	return helpers.NewSecurityEnv(t, opts), box
}

// errorCode returns the "code" of an error body.
func errorCode(t *testing.T, r *compattest.Response) string {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.Body, &body)
	return body.Code
}

// expectCode fails unless r has status and error code.
func expectCode(t *testing.T, r *compattest.Response, status int, code string) {
	t.Helper()
	if r.Status != status || errorCode(t, r) != code {
		t.Fatalf("got %d %s, want %d %s", r.Status, r.Body, status, code)
	}
}

// challenge signs b in and requires the two-factor redirect; it returns the offered methods.
func challenge(t *testing.T, b *helpers.TestUser) []string {
	t.Helper()
	r := b.SignIn(t)
	var body struct {
		TwoFactorRedirect bool     `json:"twoFactorRedirect"`
		TwoFactorMethods  []string `json:"twoFactorMethods"`
	}
	r.JSON(t, &body)
	if r.Status != http.StatusOK || !body.TwoFactorRedirect {
		t.Fatalf("expected a two-factor challenge, got %d %s", r.Status, r.Body)
	}
	return body.TwoFactorMethods
}

// browserFor returns a fresh browser for the same account.
func browserFor(env *helpers.SecurityEnv, u *helpers.TestUser) *helpers.TestUser {
	b := env.NewBrowser()
	b.ID, b.Email, b.Password = u.ID, u.Email, u.Password
	return b
}

// totpAt is the TOTP code of secret at t.
func totpAt(secret string, at time.Time) string {
	return tfservices.TOTP(secret, at, 30*time.Second, 6)
}

// TestTwoFactor_ChallengeAttemptLimit: ChallengeAllowedAttempts (default 5) wrong codes of any method end
// the pending sign-in; after that even the correct TOTP is refused with INVALID_TWO_FACTOR_COOKIE.
func TestTwoFactor_ChallengeAttemptLimit(t *testing.T) {
	const allowed = tfconfig.DefaultChallengeAllowedAttempts
	wrongTOTP := func(t *testing.T, b *helpers.TestUser) {
		expectCode(t, b.Post(t, "/two-factor/verify-totp", map[string]any{"code": "000000x"}), http.StatusUnauthorized, "INVALID_CODE")
	}
	wrongBackup := func(t *testing.T, b *helpers.TestUser) {
		expectCode(t, b.Post(t, "/two-factor/verify-backup-code", map[string]any{"code": "wrong-code"}), http.StatusUnauthorized, "INVALID_BACKUP_CODE")
	}
	wrongOTP := func(t *testing.T, b *helpers.TestUser) {
		expectCode(t, b.Post(t, "/two-factor/verify-otp", map[string]any{"code": "x"}), http.StatusUnauthorized, "INVALID_CODE")
	}
	cases := map[string][]func(*testing.T, *helpers.TestUser){
		"totp":   {wrongTOTP, wrongTOTP, wrongTOTP, wrongTOTP, wrongTOTP},
		"backup": {wrongBackup, wrongBackup, wrongBackup, wrongBackup, wrongBackup},
		"otp":    {wrongOTP, wrongOTP, wrongOTP, wrongOTP, wrongOTP},
		"mixed":  {wrongTOTP, wrongBackup, wrongOTP, wrongTOTP, wrongBackup},
	}
	for name, guesses := range cases {
		t.Run(name, func(t *testing.T) {
			if len(guesses) != allowed {
				t.Fatalf("test needs %d guesses", allowed)
			}
			env, _ := newTwoFactorEnv(t, tfconfig.Config{}, nil)
			u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-limit-"+name))

			// Step 1: allowed-1 wrong guesses leave the challenge usable
			b := browserFor(env, u.TestUser)
			challenge(t, b)
			if r := b.Post(t, "/two-factor/send-otp", nil); r.Status != http.StatusOK {
				t.Fatalf("send-otp: %d %s", r.Status, r.Body)
			}
			for _, g := range guesses[:allowed-1] {
				g(t, b)
			}
			if r := b.Post(t, "/two-factor/verify-totp", map[string]any{"code": u.TOTP()}); r.Status != http.StatusOK {
				t.Fatalf("correct code after %d wrong ones must pass: %d %s", allowed-1, r.Status, r.Body)
			}

			// Step 2: allowed wrong guesses revoke a new challenge
			b2 := browserFor(env, u.TestUser)
			challenge(t, b2)
			if r := b2.Post(t, "/two-factor/send-otp", nil); r.Status != http.StatusOK {
				t.Fatalf("send-otp: %d %s", r.Status, r.Body)
			}
			for _, g := range guesses {
				g(t, b2)
			}
			next := totpAt(u.Secret, time.Now().Add(30*time.Second)) // a step not used in Step 1
			expectCode(t, b2.Post(t, "/two-factor/verify-totp", map[string]any{"code": next}), http.StatusUnauthorized, "INVALID_TWO_FACTOR_COOKIE")
			expectCode(t, b2.Post(t, "/two-factor/verify-backup-code", map[string]any{"code": u.BackupCodes[0]}), http.StatusUnauthorized, "INVALID_TWO_FACTOR_COOKIE")
		})
	}
}

// TestTwoFactor_ChallengeConcurrentGuesses: parallel wrong guesses on one challenge are all counted.
func TestTwoFactor_ChallengeConcurrentGuesses(t *testing.T) {
	env, _ := newTwoFactorEnv(t, tfconfig.Config{}, nil)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-parallel"))
	b := browserFor(env, u.TestUser)
	challenge(t, b)
	helpers.RunConcurrently(20, func(int) {
		b.Post(t, "/two-factor/verify-totp", map[string]any{"code": "000000x"})
	})
	expectCode(t, b.Post(t, "/two-factor/verify-totp", map[string]any{"code": u.TOTP()}), http.StatusUnauthorized, "INVALID_TWO_FACTOR_COOKIE")
}

// TestTwoFactor_TOTPReplayRejected: a TOTP code (time step) accepted once is refused afterwards, so is an
// older step; the next step is accepted.
func TestTwoFactor_TOTPReplayRejected(t *testing.T) {
	env, _ := newTwoFactorEnv(t, tfconfig.Config{}, nil)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-replay"))
	now := time.Now()
	svc := env.TwoFactorPlugin.Service()
	svc.SetClock(func() time.Time { return now })
	t.Cleanup(func() { svc.SetClock(time.Now) })

	// Step 1: the current code signs in once
	code := totpAt(u.Secret, now)
	a := browserFor(env, u.TestUser)
	challenge(t, a)
	if r := a.Post(t, "/two-factor/verify-totp", map[string]any{"code": code}); r.Status != http.StatusOK {
		t.Fatalf("first use: %d %s", r.Status, r.Body)
	}
	// Step 2: the same code in another sign-in is a replay
	b := browserFor(env, u.TestUser)
	challenge(t, b)
	expectCode(t, b.Post(t, "/two-factor/verify-totp", map[string]any{"code": code}), http.StatusUnauthorized, "INVALID_CODE")
	// Step 3: the previous step (still inside the ±1 window) is older, so refused too
	expectCode(t, b.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, now.Add(-30*time.Second))}), http.StatusUnauthorized, "INVALID_CODE")
	// Step 4: the next step is accepted
	if r := b.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, now.Add(30*time.Second))}); r.Status != http.StatusOK {
		t.Fatalf("next step: %d %s", r.Status, r.Body)
	}
	// Step 5: once time moves on, the following step works again
	now = now.Add(60 * time.Second)
	c := browserFor(env, u.TestUser)
	challenge(t, c)
	expectCode(t, c.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, now.Add(-30*time.Second))}), http.StatusUnauthorized, "INVALID_CODE")
	if r := c.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, now)}); r.Status != http.StatusOK {
		t.Fatalf("later step: %d %s", r.Status, r.Body)
	}
}

// TestTwoFactor_TOTPClockSkewWindow: the ±1 step window still works with replay protection: a code of the
// previous step is accepted first, then the current one, then the next one.
func TestTwoFactor_TOTPClockSkewWindow(t *testing.T) {
	env, _ := newTwoFactorEnv(t, tfconfig.Config{}, nil)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-skew"))
	now := time.Now().Add(5 * time.Minute) // well past the setup step
	svc := env.TwoFactorPlugin.Service()
	svc.SetClock(func() time.Time { return now })
	t.Cleanup(func() { svc.SetClock(time.Now) })
	for _, off := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		b := browserFor(env, u.TestUser)
		challenge(t, b)
		if r := b.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, now.Add(off))}); r.Status != http.StatusOK {
			t.Fatalf("code at offset %v: %d %s", off, r.Status, r.Body)
		}
	}
	// two steps away is outside the window
	b := browserFor(env, u.TestUser)
	challenge(t, b)
	expectCode(t, b.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, now.Add(60*time.Second))}), http.StatusUnauthorized, "INVALID_CODE")
}

// TestTwoFactor_TOTPConcurrentReplay: several pending sign-ins submit the same code at once; one wins.
func TestTwoFactor_TOTPConcurrentReplay(t *testing.T) {
	env, _ := newTwoFactorEnv(t, tfconfig.Config{}, nil)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-race"))
	now := time.Now().Add(5 * time.Minute)
	svc := env.TwoFactorPlugin.Service()
	svc.SetClock(func() time.Time { return now })
	t.Cleanup(func() { svc.SetClock(time.Now) })
	// Step 1: a first sign-in creates the replay marker (so the race below is on the compare-and-swap)
	first := browserFor(env, u.TestUser)
	challenge(t, first)
	if r := first.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(u.Secret, now.Add(-30*time.Second))}); r.Status != http.StatusOK {
		t.Fatalf("first sign-in: %d %s", r.Status, r.Body)
	}
	// Step 2: N browsers race with the current code
	const n = 6
	browsers := make([]*helpers.TestUser, n)
	for i := range browsers {
		browsers[i] = browserFor(env, u.TestUser)
		challenge(t, browsers[i])
	}
	code := totpAt(u.Secret, now)
	statuses := make([]int, n)
	helpers.RunConcurrently(n, func(i int) {
		statuses[i] = browsers[i].Post(t, "/two-factor/verify-totp", map[string]any{"code": code}).Status
	})
	if got := countOK(statuses); got != 1 {
		t.Fatalf("one TOTP code must sign in once, got %d: %v", got, statuses)
	}
}

// TestTwoFactor_EnableCreateFailureLeavesDisabled: with SkipVerificationOnEnable, a failing secret write
// leaves twoFactorEnabled=false and the session usable (C2); a failed re-enable keeps the old secret.
func TestTwoFactor_EnableCreateFailureLeavesDisabled(t *testing.T) {
	repo := &failingTFRepo{}
	env, _ := newTwoFactorEnv(t, tfconfig.Config{SkipVerificationOnEnable: true}, repo)

	// Step 1: first enable fails at the twoFactor insert
	u := env.SignUp(t, helpers.UniqueEmail("tf-enable-fail"))
	repo.failCreate.Store(true)
	if r := u.Post(t, "/two-factor/enable", map[string]any{"password": u.Password}); r.Status == http.StatusOK {
		t.Fatalf("enable must fail when the secret can't be stored: %s", r.Body)
	}
	var user models.User
	if err := env.DB.Where("id = ?", u.ID).Take(&user).Error; err != nil {
		t.Fatal(err)
	}
	if user.TwoFactorEnabled {
		t.Fatal("twoFactorEnabled must stay false when the secret write failed")
	}
	if !u.HasSession(t) {
		t.Fatal("the caller's session must survive the failed enable")
	}
	b := browserFor(env, u)
	if r := b.SignIn(t); r.Status != http.StatusOK || b.Token == "" {
		t.Fatalf("sign-in must not be challenged: %d %s", r.Status, r.Body)
	}

	// Step 2: enable works once the store does
	repo.failCreate.Store(false)
	r := u.Post(t, "/two-factor/enable", map[string]any{"password": u.Password})
	if r.Status != http.StatusOK {
		t.Fatalf("enable: %d %s", r.Status, r.Body)
	}
	var en struct {
		TotpURI string `json:"totpURI"`
	}
	r.JSON(t, &en)
	secret, err := tfservices.ParseTOTPURI(en.TotpURI)
	if err != nil {
		t.Fatal(err)
	}

	// Step 3: a failed re-enable rolls back: the old secret keeps working at sign-in
	repo.failCreate.Store(true)
	if r := u.Post(t, "/two-factor/enable", map[string]any{"password": u.Password}); r.Status == http.StatusOK {
		t.Fatalf("re-enable must fail: %s", r.Body)
	}
	repo.failCreate.Store(false)
	c := browserFor(env, u)
	if m := challenge(t, c); !slices.Contains(m, "totp") {
		t.Fatalf("old verified secret must still be offered, methods = %v", m)
	}
	if r := c.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(secret, time.Now())}); r.Status != http.StatusOK {
		t.Fatalf("old secret after failed re-enable: %d %s", r.Status, r.Body)
	}
}

// TestTwoFactor_ReEnableDoesNotCarryVerified: enabling again while 2FA is on stores the new secret
// unverified (N20). 2FA stays on, TOTP is not offered until the new secret is verified, the new backup codes
// work, and verifying the new secret restores TOTP sign-in.
func TestTwoFactor_ReEnableDoesNotCarryVerified(t *testing.T) {
	env, _ := newTwoFactorEnv(t, tfconfig.Config{}, nil)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-reenable"))

	// Step 1: sign in with TOTP and enable again
	challenge(t, u.TestUser)
	if r := u.Post(t, "/two-factor/verify-totp", map[string]any{"code": u.TOTP()}); r.Status != http.StatusOK {
		t.Fatalf("verify: %d %s", r.Status, r.Body)
	}
	r := u.Post(t, "/two-factor/enable", map[string]any{"password": u.Password})
	if r.Status != http.StatusOK {
		t.Fatalf("re-enable: %d %s", r.Status, r.Body)
	}
	var en struct {
		TotpURI     string   `json:"totpURI"`
		BackupCodes []string `json:"backupCodes"`
	}
	r.JSON(t, &en)
	newSecret, err := tfservices.ParseTOTPURI(en.TotpURI)
	if err != nil {
		t.Fatal(err)
	}

	// Step 2: the new row is unverified, 2FA is still on
	var row tfmodels.TwoFactor
	if err := env.DB.Where("user_id = ?", u.ID).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Verified {
		t.Fatal("a brand-new secret must not inherit Verified=true")
	}
	var user models.User
	if err := env.DB.Where("id = ?", u.ID).Take(&user).Error; err != nil || !user.TwoFactorEnabled {
		t.Fatalf("2FA must stay on: %v %+v", err, user.TwoFactorEnabled)
	}

	// Step 3: sign-in offers no TOTP, refuses TOTP codes and accepts a new backup code
	b := browserFor(env, u.TestUser)
	if m := challenge(t, b); slices.Contains(m, "totp") {
		t.Fatalf("unverified secret must not be offered, methods = %v", m)
	}
	expectCode(t, b.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(newSecret, time.Now())}), http.StatusBadRequest, "TOTP_NOT_ENABLED")
	if r := b.Post(t, "/two-factor/verify-backup-code", map[string]any{"code": en.BackupCodes[0]}); r.Status != http.StatusOK {
		t.Fatalf("new backup code: %d %s", r.Status, r.Body)
	}

	// Step 4: verifying the new secret while signed in brings TOTP back
	if r := b.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(newSecret, time.Now())}); r.Status != http.StatusOK {
		t.Fatalf("verify new secret: %d %s", r.Status, r.Body)
	}
	c := browserFor(env, u.TestUser)
	if m := challenge(t, c); !slices.Contains(m, "totp") {
		t.Fatalf("verified secret must be offered, methods = %v", m)
	}
	if r := c.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(newSecret, time.Now().Add(30*time.Second))}); r.Status != http.StatusOK {
		t.Fatalf("sign-in with the new secret: %d %s", r.Status, r.Body)
	}
}

// TestTwoFactor_DisableRevokesTrustOnAllDevices: two browsers trust the device; disabling 2FA from one
// removes both trust records, so after a re-enable the other browser is challenged again (A HIGH-07.3).
func TestTwoFactor_DisableRevokesTrustOnAllDevices(t *testing.T) {
	env, _ := newTwoFactorEnv(t, tfconfig.Config{}, nil)
	u := env.CreateTwoFactorUser(t, helpers.UniqueEmail("tf-trust"))

	// Step 1: browser A (TOTP) and browser B (backup code) both trust their device
	a := browserFor(env, u.TestUser)
	challenge(t, a)
	if r := a.Post(t, "/two-factor/verify-totp", map[string]any{"code": u.TOTP(), "trustDevice": true}); r.Status != http.StatusOK {
		t.Fatalf("A verify: %d %s", r.Status, r.Body)
	}
	b := browserFor(env, u.TestUser)
	challenge(t, b)
	if r := b.Post(t, "/two-factor/verify-backup-code", map[string]any{"code": u.BackupCodes[0], "trustDevice": true}); r.Status != http.StatusOK {
		t.Fatalf("B verify: %d %s", r.Status, r.Body)
	}
	var trusted int64
	env.DB.Model(&models.Verification{}).Where("identifier LIKE ? AND value = ?", "trust-device-%", u.ID).Count(&trusted)
	if trusted != 2 {
		t.Fatalf("expected 2 trust rows, got %d", trusted)
	}

	// Step 2: A disables 2FA; every trust row of the user is gone
	if r := a.Post(t, "/two-factor/disable", map[string]any{"password": u.Password}); r.Status != http.StatusOK {
		t.Fatalf("disable: %d %s", r.Status, r.Body)
	}
	env.DB.Model(&models.Verification{}).Where("identifier LIKE ? AND value = ?", "trust-device-%", u.ID).Count(&trusted)
	if trusted != 0 {
		t.Fatalf("disable must revoke every trusted device, %d left", trusted)
	}

	// Step 3: A turns 2FA on again
	r := a.Post(t, "/two-factor/enable", map[string]any{"password": u.Password})
	if r.Status != http.StatusOK {
		t.Fatalf("re-enable: %d %s", r.Status, r.Body)
	}
	var en struct {
		TotpURI string `json:"totpURI"`
	}
	r.JSON(t, &en)
	secret, err := tfservices.ParseTOTPURI(en.TotpURI)
	if err != nil {
		t.Fatal(err)
	}
	if r := a.Post(t, "/two-factor/verify-totp", map[string]any{"code": totpAt(secret, time.Now())}); r.Status != http.StatusOK {
		t.Fatalf("verify new secret: %d %s", r.Status, r.Body)
	}

	// Step 4: B signs out and in again: its old trust_device cookie no longer skips the challenge
	b.SignOut(t)
	challenge(t, b)
}
