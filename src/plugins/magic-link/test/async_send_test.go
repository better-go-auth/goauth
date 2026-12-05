package test

// Limitations fix: the magic-link send follows GoAuth.SendEmailAsync, and the token row is stored before
// the send is queued.

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	mlconfig "github.com/better-go-auth/goauth/src/plugins/magic-link/config"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
)

func asyncMail(c *config.AuthConfig) { c.GoAuth.SendEmailAsync = nil }

func TestMagicLink_AsyncSlowSenderDoesNotDelayRequest(t *testing.T) {
	release := make(chan struct{})
	started := make(chan mlconfig.SendMagicLinkData, 1)
	env := newEnv(t, mlconfig.MagicLinkConfig{
		SendMagicLink: func(data mlconfig.SendMagicLinkData, _ *http.Request) error {
			started <- data
			<-release
			return nil
		},
	}, nil, compattest.WithConfig(asyncMail))

	// Step 1: the request answers while the sender is blocked
	begin := time.Now()
	res := env.s.Post(t, signInPath, map[string]any{"email": "slow@example.com"})
	if res.Status != http.StatusOK || time.Since(begin) > 5*time.Second {
		t.Fatalf("sign-in waited for the sender or failed: %d %s", res.Status, res.Body)
	}
	// Step 2: the send still happens, and the link works (the token row was stored before the send)
	var data mlconfig.SendMagicLinkData
	select {
	case data = <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background send never started")
	}
	close(release)
	verify := env.s.Get(t, verifyPathFromURL(t, data.URL))
	if verify.Status >= 400 {
		t.Fatalf("link from the background send does not verify: %d %s", verify.Status, verify.Body)
	}
}

func TestMagicLink_AsyncFailingSenderDoesNotFailRequest(t *testing.T) {
	called := make(chan struct{}, 1)
	env := newEnv(t, mlconfig.MagicLinkConfig{
		SendMagicLink: func(mlconfig.SendMagicLinkData, *http.Request) error {
			called <- struct{}{}
			return errors.New("smtp down")
		},
	}, nil, compattest.WithConfig(asyncMail))
	res := env.s.Post(t, signInPath, map[string]any{"email": "fail@example.com"})
	if res.Status != http.StatusOK {
		t.Fatalf("a failing background sender must not fail the request: %d %s", res.Status, res.Body)
	}
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("sender was not called")
	}
}

func TestMagicLink_SyncReturnsSenderError(t *testing.T) {
	env := newEnv(t, mlconfig.MagicLinkConfig{
		SendMagicLink: func(mlconfig.SendMagicLinkData, *http.Request) error { return errors.New("smtp down") },
	}, nil)
	res := env.s.Post(t, signInPath, map[string]any{"email": "sync@example.com"})
	if res.Status == http.StatusOK {
		t.Fatalf("sync mode must return the sender error, got 200 (%s)", res.Body)
	}
}
