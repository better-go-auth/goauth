package security

// Phase 6.1 regression tests (C7): verification, password-reset and OTP emails are sent from a background
// worker by default (GoAuth.SendEmailAsync), so a slow or failing mail server neither slows the response
// nor shows whether the address has an account. The assertions are about ordering (the response arrives
// while the sender is still blocked), not about wall-clock thresholds, except the parity test which uses a
// generous margin.

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/plugins"
	emailotp "github.com/better-go-auth/goauth/src/plugins/email-otp"
	emailotpconfig "github.com/better-go-auth/goauth/src/plugins/email-otp/config"
	"github.com/better-go-auth/goauth/src/tests/helpers"
)

// blockingSender is a mail sender that reports it was called and then waits until released.
type blockingSender struct {
	started chan string
	release chan struct{}
	calls   atomic.Int64
	err     error
}

func newBlockingSender(err error) *blockingSender {
	return &blockingSender{started: make(chan string, 16), release: make(chan struct{}), err: err}
}

func (b *blockingSender) wait(to string) error {
	b.calls.Add(1)
	b.started <- to
	<-b.release
	return b.err
}

// emailAsyncEnv starts a server whose three core senders are the blocking sender. async picks the mode
// (nil keeps the production default, config.SyncEmail() is inline).
func emailAsyncEnv(t *testing.T, s *blockingSender, async *bool, mutate ...func(*config.AuthConfig)) *helpers.SecurityEnv {
	t.Helper()
	return helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.GoAuth.SendEmailAsync = async
		c.EmailVerification.SendVerificationEmail = func(d config.EmailVerificationData, _ *http.Request) error { return s.wait(d.User.Email) }
		c.EmailAndPassword.SendResetPassword = func(d config.ResetPasswordData, _ *http.Request) error { return s.wait(d.User.Email) }
		for _, m := range mutate {
			m(c)
		}
	}})
}

// within runs fn and fails the test when it has not returned after d (fn keeps running in the background).
func within(t *testing.T, d time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not return within %s while the sender was blocked", what, d)
	}
}

// TestEmailAsync_SlowSenderDoesNotBlockResponse: with the default (async) mode each email-sending endpoint
// answers while its sender is still blocked, and the sender is invoked afterwards from the background.
func TestEmailAsync_SlowSenderDoesNotBlockResponse(t *testing.T) {
	cases := []struct {
		name string
		// run sends the request and returns the response status
		run func(t *testing.T, env *helpers.SecurityEnv, email string) int
	}{
		{"request-password-reset", func(t *testing.T, env *helpers.SecurityEnv, email string) int {
			return env.NewBrowser().Post(t, "/request-password-reset", map[string]any{"email": email, "redirectTo": "/"}).Status
		}},
		{"sign-up with RequireEmailVerification", func(t *testing.T, env *helpers.SecurityEnv, email string) int {
			return env.NewBrowser().Post(t, "/sign-up/email", map[string]any{"email": email, "password": helpers.SecurityTestPassword, "name": "N"}).Status
		}},
		{"send-verification-email (anonymous)", func(t *testing.T, env *helpers.SecurityEnv, email string) int {
			// the user is created first (its own sign-up mail is released before the call under test)
			return env.NewBrowser().Post(t, "/send-verification-email", map[string]any{"email": email}).Status
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newBlockingSender(nil)
			env := emailAsyncEnv(t, s, nil, func(c *config.AuthConfig) { c.EmailAndPassword.RequireEmailVerification = true })
			defer close(s.release) // never leave a background send hanging
			email := helpers.UniqueEmail("async")
			// Step 1: an existing, unverified user (sign-up mail is blocked in the background, then released)
			if tc.name != "sign-up with RequireEmailVerification" {
				within(t, 5*time.Second, "sign-up", func() {
					env.NewBrowser().Post(t, "/sign-up/email", map[string]any{"email": email, "password": helpers.SecurityTestPassword, "name": "N"})
				})
				<-s.started
				s.release <- struct{}{}
			}
			// Step 2: the endpoint answers 200 although its sender is blocked
			var status int
			within(t, 5*time.Second, tc.name, func() { status = tc.run(t, env, email) })
			if status != http.StatusOK {
				t.Fatalf("status = %d, want 200", status)
			}
			// Step 3: the sender is called from the background afterwards
			select {
			case to := <-s.started:
				if to != email {
					t.Fatalf("sender got %q, want %q", to, email)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the background sender was never invoked")
			}
		})
	}
}

// TestEmailAsync_SenderErrorHandling: a failing sender is logged and hidden in async mode, and surfaced to
// the caller in synchronous mode (SendEmailAsync=false), for every sending endpoint.
func TestEmailAsync_SenderErrorHandling(t *testing.T) {
	for _, mode := range []struct {
		name      string
		async     *bool
		wantError bool
	}{
		{"async (default)", nil, false},
		{"sync", config.SyncEmail(), true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			s := newBlockingSender(errors.New("smtp down"))
			close(s.release) // senders fail immediately
			env := emailAsyncEnv(t, s, mode.async)
			user := env.SignUp(t, helpers.UniqueEmail("senderr"))
			for _, ep := range []struct {
				path string
				body map[string]any
				u    *helpers.TestUser
			}{
				{"/request-password-reset", map[string]any{"email": user.Email, "redirectTo": "/"}, env.NewBrowser()},
				{"/send-verification-email", map[string]any{"email": user.Email}, user},
			} {
				status := ep.u.Post(t, ep.path, ep.body).Status
				if mode.wantError && status == http.StatusOK {
					t.Errorf("%s: sync mode must surface the sender error, got 200", ep.path)
				}
				if !mode.wantError && status != http.StatusOK {
					t.Errorf("%s: async mode must hide the sender error, got %d", ep.path, status)
				}
			}
		})
	}
}

// TestEmailAsync_ResponseTimeDoesNotDependOnSender: a 700ms sender delays a request for an existing account
// by (almost) nothing, so existing and unknown addresses answer in about the same time. The margin is
// generous (the sender delay is 7x the allowed difference) to stay stable on slow machines.
func TestEmailAsync_ResponseTimeDoesNotDependOnSender(t *testing.T) {
	const senderDelay = 700 * time.Millisecond
	const margin = 350 * time.Millisecond
	var sent atomic.Int64
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{Config: func(c *config.AuthConfig) {
		c.GoAuth.SendEmailAsync = nil
		c.EmailAndPassword.SendResetPassword = func(config.ResetPasswordData, *http.Request) error {
			time.Sleep(senderDelay)
			sent.Add(1)
			return nil
		}
	}})
	user := env.SignUp(t, helpers.UniqueEmail("timing"))
	timeIt := func(email string) time.Duration {
		start := time.Now()
		if r := env.NewBrowser().Post(t, "/request-password-reset", map[string]any{"email": email, "redirectTo": "/"}); r.Status != http.StatusOK {
			t.Fatalf("status = %d: %s", r.Status, r.Body)
		}
		return time.Since(start)
	}
	known, unknown := timeIt(user.Email), timeIt(helpers.UniqueEmail("nobody"))
	if known > unknown+margin {
		t.Fatalf("existing account took %s vs %s for an unknown one: the sender latency leaks", known, unknown)
	}
	// the mail was still sent, just not inside the request
	deadline := time.Now().Add(5 * time.Second)
	for sent.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if sent.Load() != 1 {
		t.Fatalf("background sends = %d, want 1", sent.Load())
	}
}

// TestEmailAsync_EmailOTPSenderRunsInBackground: the email-otp plugin hands the code to its sender from the
// background in async mode; the response does not wait for it.
func TestEmailAsync_EmailOTPSenderRunsInBackground(t *testing.T) {
	started := make(chan string, 4)
	release := make(chan struct{})
	defer close(release)
	cfg := emailotpconfig.EmailOTPConfig{SendVerificationOTP: func(d emailotpconfig.SendVerificationOTPData, _ *http.Request) error {
		started <- d.Email
		<-release
		return nil
	}}
	disabled := false
	cfg.RateLimit.Enabled = &disabled
	env := helpers.NewSecurityEnv(t, helpers.SecurityEnvOptions{
		Plugins: []plugins.Plugin{emailotp.New(cfg)},
		Config:  func(c *config.AuthConfig) { c.GoAuth.SendEmailAsync = nil },
	})
	email := helpers.UniqueEmail("otpasync")
	var status int
	within(t, 5*time.Second, "send-verification-otp", func() {
		status = env.NewBrowser().Post(t, "/email-otp/send-verification-otp", map[string]any{"email": email, "type": "sign-in"}).Status
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	select {
	case got := <-started:
		if got != email {
			t.Fatalf("OTP sender got %q, want %q", got, email)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the OTP sender was never invoked")
	}
}
