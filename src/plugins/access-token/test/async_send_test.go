package test

// Limitations fix: the access-token plugin's code sender follows GoAuth.SendEmailAsync, and the code is
// stored before the send.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/app/repository/gormauth"
	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins/access-token/services"
)

// funcSender adapts a function to config.VerificationSender.
type funcSender func(to, code string) error

func (f funcSender) SendVerificationCode(to, code string) error { return f(to, code) }

func newVerificationSvc(t *testing.T, send funcSender, async bool) (*services.VerificationService, repo_interfaces.IAuthRepos) {
	t.Helper()
	repos := gormauth.NewAuthRepos(setupTestDB(t))
	svc := services.NewVerificationService(repos, config.EmailVerification{
		GoAuth: config.EmailVerificationGoAuth{CodeSender: send, CodeExpiresIn: time.Minute},
	})
	gc := config.GoAuthConfig{}
	if !async {
		gc.SendEmailAsync = config.SyncEmail()
	}
	svc.EnableBackgroundSend(gc)
	return svc, repos
}

func TestSendVerification_AsyncSlowSenderDoesNotDelayRequest(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var svc *services.VerificationService
	var repos repo_interfaces.IAuthRepos
	var storedAtSend bool
	svc, repos = newVerificationSvc(t, func(to, code string) error {
		started <- struct{}{}
		// the code row must exist before the send runs
		v, err := repos.FindVerificationValue(context.Background(), models.PurposeEmailVerification.Make(to))
		storedAtSend = err == nil && v != nil
		<-release
		return nil
	}, true)

	begin := time.Now()
	if _, err := svc.SendVerification(context.Background(), "slow@example.com", models.PurposeEmailVerification, nil); err != nil {
		t.Fatalf("SendVerification: %v", err)
	}
	if time.Since(begin) > 5*time.Second {
		t.Fatal("SendVerification waited for the sender")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background send never started")
	}
	close(release)
	svc.WaitForEmails()
	if !storedAtSend {
		t.Fatal("the code was not stored before the send ran")
	}
}

func TestSendVerification_AsyncFailingSenderDoesNotFailRequest(t *testing.T) {
	called := make(chan struct{}, 1)
	svc, _ := newVerificationSvc(t, func(string, string) error {
		called <- struct{}{}
		return errors.New("smtp down")
	}, true)
	if _, err := svc.SendVerification(context.Background(), "fail@example.com", models.PurposeEmailVerification, nil); err != nil {
		t.Fatalf("a failing background sender must not fail the request: %v", err)
	}
	svc.WaitForEmails()
	select {
	case <-called:
	default:
		t.Fatal("sender was not called")
	}
}

func TestSendVerification_SyncReturnsSenderError(t *testing.T) {
	svc, _ := newVerificationSvc(t, func(string, string) error { return errors.New("smtp down") }, false)
	if _, err := svc.SendVerification(context.Background(), "sync@example.com", models.PurposeEmailVerification, nil); err == nil {
		t.Fatal("sync mode must return the sender error")
	}
}
