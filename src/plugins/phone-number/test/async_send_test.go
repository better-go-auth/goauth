package test

// Limitations fix: the SMS sends follow GoAuth.SendEmailAsync (background by default, inline with
// config.SyncEmail()), and the code is stored before the send is queued.

import (
	"net/http"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	phoneconfig "github.com/better-go-auth/goauth/src/plugins/phone-number/config"
)

func TestSendOTP_AsyncSlowSenderDoesNotDelayRequest(t *testing.T) {
	const phone = "+15550001111"
	release := make(chan struct{})
	started := make(chan struct{})
	var h *harness
	var storedAtSend bool
	cfg := phoneconfig.PhoneNumberConfig{
		SendOTP: func(data phoneconfig.OTPData, _ *http.Request) error {
			close(started)
			// the code row must exist before the send runs
			storedAtSend = h.verification(t, phone) != nil
			<-release
			return nil
		},
	}
	// nil restores the default (background sends); the compat server sends inline otherwise
	h = newHarness(t, cfg, func(c *config.AuthConfig) { c.GoAuth.SendEmailAsync = nil })

	// Step 1: the request answers while the sender is still blocked
	begin := time.Now()
	expectOK(t, h.Post(t, "/api/auth/phone-number/send-otp", map[string]any{"phoneNumber": phone}))
	if time.Since(begin) > 5*time.Second {
		t.Fatal("send-otp waited for the sender")
	}
	// Step 2: the send still happens, after the code was stored
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background send never started")
	}
	close(release)
	h.plugin.Service().Kit().WaitForEmails()
	if !storedAtSend {
		t.Fatal("the code was not stored before the send ran")
	}
}

func TestSendOTP_AsyncFailingSenderDoesNotFailRequest(t *testing.T) {
	const phone = "+15550002222"
	called := make(chan struct{}, 1)
	cfg := phoneconfig.PhoneNumberConfig{
		SendOTP: func(phoneconfig.OTPData, *http.Request) error {
			called <- struct{}{}
			return http.ErrAbortHandler
		},
	}
	h := newHarness(t, cfg, func(c *config.AuthConfig) { c.GoAuth.SendEmailAsync = nil })
	expectOK(t, h.Post(t, "/api/auth/phone-number/send-otp", map[string]any{"phoneNumber": phone}))
	h.plugin.Service().Kit().WaitForEmails()
	select {
	case <-called:
	default:
		t.Fatal("sender was not called")
	}
}

func TestSendOTP_SyncReturnsSenderError(t *testing.T) {
	const phone = "+15550003333"
	cfg := phoneconfig.PhoneNumberConfig{
		SendOTP: func(phoneconfig.OTPData, *http.Request) error { return http.ErrAbortHandler },
	}
	// the compat server runs with config.SyncEmail()
	h := newHarness(t, cfg)
	r := h.Post(t, "/api/auth/phone-number/send-otp", map[string]any{"phoneNumber": phone})
	if r.Status == http.StatusOK {
		t.Fatalf("sync mode must return the sender error, got 200 (%s)", r.Body)
	}
}
