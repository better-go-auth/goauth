package test

// Limitations fix: the sign-up verification mail follows GoAuth.SendEmailAsync.

import (
	"net/http"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	socialconfig "github.com/better-go-auth/goauth/src/plugins/social/config"
	"github.com/better-go-auth/goauth/src/plugins/social/socialtest"
)

func TestSignUpVerificationMail_AsyncSlowFailingSenderDoesNotDelayOrFailSignIn(t *testing.T) {
	release := make(chan struct{})
	started := make(chan string, 1)
	e := newEnv(t, envOpts{core: func(c *config.AuthConfig) {
		c.GoAuth.SendEmailAsync = nil
		c.EmailVerification.SendOnSignUp = socialconfig.Bool(true)
		c.EmailVerification.SendVerificationEmail = func(d config.EmailVerificationData, _ *http.Request) error {
			started <- d.User.Email
			<-release
			return http.ErrAbortHandler
		}
	}})
	e.fake.SetUser(socialtest.Profile{Sub: "async-nv", Email: "async-nv@example.com", EmailVerified: false})

	// Step 1: the sign-in completes while the sender is blocked (and later fails)
	begin := time.Now()
	location(t, e.flow(t, map[string]any{"callbackURL": "/after"}))
	if time.Since(begin) > 10*time.Second {
		t.Fatal("sign-in waited for the verification mail")
	}
	// Step 2: the mail is still sent in the background
	select {
	case to := <-started:
		if to != "async-nv@example.com" {
			t.Fatalf("mail sent to %q", to)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("background send never started")
	}
	close(release)
}
