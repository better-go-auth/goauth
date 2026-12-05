package test

// Limitations fix: the two-factor OTP send follows GoAuth.SendEmailAsync; the code is stored before the
// send is queued.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	tfconfig "github.com/better-go-auth/goauth/src/plugins/two-factor/config"
)

func TestOTP_AsyncSlowSenderDoesNotDelayRequest(t *testing.T) {
	release := make(chan struct{})
	started := make(chan string, 1)
	e := newEnv(t, tfconfig.Config{OTPOptions: tfconfig.OTPOptions{
		SendOTP: func(_ context.Context, data tfconfig.SendOTPData, _ *http.Request) error {
			started <- data.OTP
			<-release
			return nil
		},
	}}, false, func(c *config.AuthConfig) { c.GoAuth.SendEmailAsync = nil })
	e.signUp("asyncotp@example.com")

	// Step 1: the request answers while the sender is blocked
	begin := time.Now()
	expectStatus(t, e.post("/two-factor/send-otp", nil), 200)
	if time.Since(begin) > 5*time.Second {
		t.Fatal("send-otp waited for the sender")
	}
	// Step 2: the send still happens, and the code it carries was stored before
	var otp string
	select {
	case otp = <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background send never started")
	}
	close(release)
	rows := e.verificationByPrefix("2fa-otp-")
	if len(rows) != 1 || rows[0].Value == "" {
		t.Fatalf("the OTP row was not stored before the send: %v", rows)
	}
	if otp == "" {
		t.Fatal("empty OTP handed to the sender")
	}
}

func TestOTP_AsyncFailingSenderDoesNotFailRequest(t *testing.T) {
	called := make(chan struct{}, 1)
	e := newEnv(t, tfconfig.Config{OTPOptions: tfconfig.OTPOptions{
		SendOTP: func(context.Context, tfconfig.SendOTPData, *http.Request) error {
			called <- struct{}{}
			return context.Canceled
		},
	}}, false, func(c *config.AuthConfig) { c.GoAuth.SendEmailAsync = nil })
	e.signUp("asyncfail@example.com")
	expectStatus(t, e.post("/two-factor/send-otp", nil), 200)
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("sender was not called")
	}
}
