package security

// Phase 4 email-OTP regression tests (_docs/bugs/2026-11-28-fix-and-implementation-plan.md):
//   - 4.1 (A HIGH-06 / C3): a correct OTP is accepted exactly once by concurrent requests in every flow
//     (verify-email, sign-in, reset-password, change-email); run with -race;
//   - attempt limits: exactly AllowedAttempts wrong codes, then even the correct code is refused, per type;
//   - 4.6 (C11b): reset-password hashes the new password only after the OTP was accepted.

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins"
	emailotp "github.com/better-go-auth/goauth/src/plugins/email-otp"
	emailotpconfig "github.com/better-go-auth/goauth/src/plugins/email-otp/config"
	"github.com/better-go-auth/goauth/src/providers/authcrypto"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// concurrentOTPRequests is how many requests race with the same code.
const concurrentOTPRequests = 8

// otpMailbox records the codes the email-otp plugin sends, per lower-cased address.
type otpMailbox struct {
	mu    sync.Mutex
	codes map[string]string
}

func (m *otpMailbox) send(data emailotpconfig.SendVerificationOTPData, _ *http.Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[strings.ToLower(data.Email)] = data.OTP
	return nil
}

func (m *otpMailbox) code(t *testing.T, email string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.codes[strings.ToLower(email)]
	if c == "" {
		t.Fatalf("no OTP sent to %s", email)
	}
	return c
}

// newEmailOTPEnv starts a server with the email-otp plugin (change-email on, its own rate limit off).
func newEmailOTPEnv(t *testing.T, mutate ...func(*config.AuthConfig)) (*helpers.SecurityEnv, *otpMailbox) {
	t.Helper()
	env, box, _ := newEmailOTPEnvWithBarrier(t, mutate...)
	return env, box
}

// newEmailOTPEnvWithBarrier is newEmailOTPEnv with a VerificationReadBarrier around the core repositories.
func newEmailOTPEnvWithBarrier(t *testing.T, mutate ...func(*config.AuthConfig)) (*helpers.SecurityEnv, *otpMailbox, *helpers.VerificationReadBarrier) {
	t.Helper()
	barrier := &helpers.VerificationReadBarrier{}
	box := &otpMailbox{codes: map[string]string{}}
	disabled := false
	cfg := emailotpconfig.EmailOTPConfig{SendVerificationOTP: box.send}
	cfg.RateLimit.Enabled = &disabled
	cfg.ChangeEmail.Enabled = true
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		Plugins: []plugins.Plugin{emailotp.New(cfg)},
		Repos: func(r repo_interfaces.IAuthRepos) repo_interfaces.IAuthRepos {
			barrier.IAuthRepos = r
			return barrier
		},
		Config: func(c *config.AuthConfig) {
			for _, m := range mutate {
				m(c)
			}
		},
	})
	return env, box, barrier
}

// fastPasswordHasher installs a trivial (test-only) password hasher.
func fastPasswordHasher(c *config.AuthConfig) {
	c.EmailAndPassword.Password = &config.PasswordHasher{
		Hash:   func(p string) (string, error) { return "test:" + p, nil },
		Verify: func(h, p string) (bool, error) { return h == "test:"+p, nil },
	}
}

// countOK returns how many statuses are 200.
func countOK(statuses []int) int {
	n := 0
	for _, s := range statuses {
		if s == http.StatusOK {
			n++
		}
	}
	return n
}

// sendOTP asks for a code of otpType for email and returns it.
func sendOTP(t *testing.T, env *helpers.SecurityEnv, box *otpMailbox, email string, otpType emailotpconfig.OTPType) string {
	t.Helper()
	b := env.NewBrowser()
	if r := b.Post(t, "/email-otp/send-verification-otp", map[string]any{"email": email, "type": string(otpType)}); r.Status != http.StatusOK {
		t.Fatalf("send-verification-otp %s: %d %s", otpType, r.Status, r.Body)
	}
	return box.code(t, email)
}

// TestEmailOTP_ConcurrentCorrectCodeAcceptedOnce fires the same valid code at each OTP flow in parallel and
// requires exactly one success. Before Phase 4 the code was checked without being consumed and deleted
// later, so several requests could pass (HIGH-06).
func TestEmailOTP_ConcurrentCorrectCodeAcceptedOnce(t *testing.T) {
	t.Run("verify-email", func(t *testing.T) {
		env, box, barrier := newEmailOTPEnvWithBarrier(t)
		u := env.SignUp(t, helpers.UniqueEmail("otp-verify"))
		code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeEmailVerification)
		barrier.Arm("email-verification-otp-"+strings.ToLower(u.Email), concurrentOTPRequests)
		statuses := make([]int, concurrentOTPRequests)
		helpers.RunConcurrently(concurrentOTPRequests, func(i int) {
			statuses[i] = env.NewBrowser().Post(t, "/email-otp/verify-email", map[string]any{"email": u.Email, "otp": code}).Status
		})
		if n := countOK(statuses); n != 1 {
			t.Fatalf("verify-email: %d successes, want exactly 1: %v", n, statuses)
		}
	})

	t.Run("sign-in", func(t *testing.T) {
		env, box, barrier := newEmailOTPEnvWithBarrier(t)
		u := env.SignUp(t, helpers.UniqueEmail("otp-signin"))
		before := env.DBSessionCount(t, u.ID)
		code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeSignIn)
		barrier.Arm("sign-in-otp-"+strings.ToLower(u.Email), concurrentOTPRequests)
		statuses := make([]int, concurrentOTPRequests)
		helpers.RunConcurrently(concurrentOTPRequests, func(i int) {
			statuses[i] = env.NewBrowser().Post(t, "/sign-in/email-otp", map[string]any{"email": u.Email, "otp": code}).Status
		})
		if n := countOK(statuses); n != 1 {
			t.Fatalf("sign-in: %d successes, want exactly 1: %v", n, statuses)
		}
		if got := env.DBSessionCount(t, u.ID) - before; got != 1 {
			t.Fatalf("sign-in: %d new sessions, want 1", got)
		}
	})

	t.Run("reset-password", func(t *testing.T) {
		// a cheap hasher keeps the requests in lock-step, so the race window is not hidden behind scrypt
		env, box, barrier := newEmailOTPEnvWithBarrier(t, fastPasswordHasher)
		u := env.SignUp(t, helpers.UniqueEmail("otp-reset"))
		code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeForgetPassword)
		barrier.Arm("forget-password-otp-"+strings.ToLower(u.Email), concurrentOTPRequests)
		statuses := make([]int, concurrentOTPRequests)
		helpers.RunConcurrently(concurrentOTPRequests, func(i int) {
			statuses[i] = env.NewBrowser().Post(t, "/email-otp/reset-password", map[string]any{
				"email": u.Email, "otp": code, "password": "new-password-" + string(rune('a'+i)),
			}).Status
		})
		if n := countOK(statuses); n != 1 {
			t.Fatalf("reset-password: %d successes, want exactly 1: %v", n, statuses)
		}
	})

	t.Run("change-email", func(t *testing.T) {
		env, box, barrier := newEmailOTPEnvWithBarrier(t)
		u := env.SignUp(t, helpers.UniqueEmail("otp-change"))
		newEmail := helpers.UniqueEmail("otp-changed")
		if r := u.Post(t, "/email-otp/request-email-change", map[string]any{"newEmail": newEmail}); r.Status != http.StatusOK {
			t.Fatalf("request-email-change: %d %s", r.Status, r.Body)
		}
		code := box.code(t, newEmail)
		barrier.Arm("change-email-otp-"+strings.ToLower(u.Email)+"-"+strings.ToLower(newEmail), concurrentOTPRequests)
		statuses := make([]int, concurrentOTPRequests)
		helpers.RunConcurrently(concurrentOTPRequests, func(i int) {
			statuses[i] = u.Post(t, "/email-otp/change-email", map[string]any{"newEmail": newEmail, "otp": code}).Status
		})
		if n := countOK(statuses); n != 1 {
			t.Fatalf("change-email: %d successes, want exactly 1: %v", n, statuses)
		}
	})
}

// TestEmailOTP_AttemptLimitPerType: AllowedAttempts (default 3) wrong codes, then the correct code is
// refused with TOO_MANY_ATTEMPTS, for every OTP type (guard: the counter predates Phase 4).
func TestEmailOTP_AttemptLimitPerType(t *testing.T) {
	const allowed = 3
	type flow struct {
		name string
		// prepare returns the correct code and a request function for a given code
		prepare func(t *testing.T, env *helpers.SecurityEnv, box *otpMailbox) (string, func(code string) int)
	}
	flows := []flow{
		{"verify-email", func(t *testing.T, env *helpers.SecurityEnv, box *otpMailbox) (string, func(string) int) {
			u := env.SignUp(t, helpers.UniqueEmail("lim-verify"))
			code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeEmailVerification)
			return code, func(c string) int {
				return env.NewBrowser().Post(t, "/email-otp/verify-email", map[string]any{"email": u.Email, "otp": c}).Status
			}
		}},
		{"sign-in", func(t *testing.T, env *helpers.SecurityEnv, box *otpMailbox) (string, func(string) int) {
			u := env.SignUp(t, helpers.UniqueEmail("lim-signin"))
			code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeSignIn)
			return code, func(c string) int {
				return env.NewBrowser().Post(t, "/sign-in/email-otp", map[string]any{"email": u.Email, "otp": c}).Status
			}
		}},
		{"reset-password", func(t *testing.T, env *helpers.SecurityEnv, box *otpMailbox) (string, func(string) int) {
			u := env.SignUp(t, helpers.UniqueEmail("lim-reset"))
			code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeForgetPassword)
			return code, func(c string) int {
				return env.NewBrowser().Post(t, "/email-otp/reset-password", map[string]any{"email": u.Email, "otp": c, "password": "new-password-123"}).Status
			}
		}},
		{"change-email", func(t *testing.T, env *helpers.SecurityEnv, box *otpMailbox) (string, func(string) int) {
			u := env.SignUp(t, helpers.UniqueEmail("lim-change"))
			newEmail := helpers.UniqueEmail("lim-changed")
			if r := u.Post(t, "/email-otp/request-email-change", map[string]any{"newEmail": newEmail}); r.Status != http.StatusOK {
				t.Fatalf("request-email-change: %d %s", r.Status, r.Body)
			}
			code := box.code(t, newEmail)
			return code, func(c string) int {
				return u.Post(t, "/email-otp/change-email", map[string]any{"newEmail": newEmail, "otp": c}).Status
			}
		}},
	}
	for _, f := range flows {
		t.Run(f.name, func(t *testing.T) {
			env, box := newEmailOTPEnv(t)
			code, try := f.prepare(t, env, box)
			for i := 0; i < allowed; i++ {
				if s := try("x"); s != http.StatusBadRequest {
					t.Fatalf("wrong code %d: status %d, want 400", i+1, s)
				}
			}
			if s := try(code); s != http.StatusForbidden {
				t.Fatalf("correct code after %d wrong ones: status %d, want 403 TOO_MANY_ATTEMPTS", allowed, s)
			}
		})
	}
}

// TestEmailOTP_ConcurrentWrongGuessesBounded: parallel wrong guesses can't exceed AllowedAttempts
// (guard: the counter is a compare-and-swap).
func TestEmailOTP_ConcurrentWrongGuessesBounded(t *testing.T) {
	env, box := newEmailOTPEnv(t)
	u := env.SignUp(t, helpers.UniqueEmail("otp-guess"))
	code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeSignIn)
	helpers.RunConcurrently(10, func(int) {
		env.NewBrowser().Post(t, "/sign-in/email-otp", map[string]any{"email": u.Email, "otp": "x"})
	})
	if r := env.NewBrowser().Post(t, "/sign-in/email-otp", map[string]any{"email": u.Email, "otp": code}); r.Status == http.StatusOK {
		t.Fatalf("correct code accepted after 10 parallel wrong guesses: %s", r.Body)
	}
}

// TestEmailOTP_ResetPasswordHashesOnlyAfterValidOTP: wrong codes never reach the password hasher (C11b).
func TestEmailOTP_ResetPasswordHashesOnlyAfterValidOTP(t *testing.T) {
	var hashes atomic.Int64
	env, box := newEmailOTPEnv(t, func(c *config.AuthConfig) {
		c.EmailAndPassword.Password = &config.PasswordHasher{
			Hash: func(p string) (string, error) {
				hashes.Add(1)
				return authcrypto.HashPasswordScrypt(p)
			},
			Verify: func(h, p string) (bool, error) {
				ok, _, err := authcrypto.NewPasswords(config.AuthConfig{}).Verify(h, p)
				return ok, err
			},
		}
	})
	u := env.SignUp(t, helpers.UniqueEmail("otp-hash"))
	code := sendOTP(t, env, box, u.Email, emailotpconfig.OTPTypeForgetPassword)
	// Step 1: wrong codes cost no hash
	before := hashes.Load()
	for i := 0; i < 2; i++ {
		if r := env.NewBrowser().Post(t, "/email-otp/reset-password", map[string]any{"email": u.Email, "otp": "x", "password": "new-password-123"}); r.Status != http.StatusBadRequest {
			t.Fatalf("wrong code: %d %s", r.Status, r.Body)
		}
	}
	if got := hashes.Load() - before; got != 0 {
		t.Fatalf("wrong codes hashed the password %d times", got)
	}
	// Step 2: the correct code hashes once and the new password works
	if r := env.NewBrowser().Post(t, "/email-otp/reset-password", map[string]any{"email": u.Email, "otp": code, "password": "new-password-123"}); r.Status != http.StatusOK {
		t.Fatalf("reset: %d %s", r.Status, r.Body)
	}
	if got := hashes.Load() - before; got != 1 {
		t.Fatalf("valid reset hashed %d times, want 1", got)
	}
	var acc models.Account
	if err := env.DB.Where("user_id = ? AND provider_id = ?", u.ID, models.ProvCredential).Take(&acc).Error; err != nil || acc.Password == nil {
		t.Fatalf("credential account: %v", err)
	}
}
