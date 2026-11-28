package plugins_test

// Phase 2, item 2.8 (finding N10): TriggerSessionRevoked and TriggerUserDeleted run every hook even when an
// earlier one fails, and return the failures joined.

import (
	"context"
	"errors"
	"testing"

	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins"
)

// failingHookService fails SessionRevoked and UserDeleted with err and counts its calls.
type failingHookService struct {
	plugins.DefaultHookService
	err   error
	calls *int
}

func (f failingHookService) SessionRevoked(context.Context, *models.Session) error {
	*f.calls++
	return f.err
}

func (f failingHookService) UserDeleted(context.Context, string) error {
	*f.calls++
	return f.err
}

func TestTriggerSessionRevoked_RunsAllHooksAndJoinsErrors(t *testing.T) {
	r := plugins.NewHookRegistry()
	errSvc, errFn := errors.New("service hook failed"), errors.New("callback failed")
	var svcCalls, fnCalls, okCalls int
	// Step 1: a failing service, a failing callback and a healthy callback after them
	r.Register(failingHookService{err: errSvc, calls: &svcCalls})
	r.OnSessionRevoked(func(context.Context, *models.Session) error { fnCalls++; return errFn })
	r.OnSessionRevoked(func(context.Context, *models.Session) error { okCalls++; return nil })

	// Step 2: every hook ran and both failures are reported
	err := r.TriggerSessionRevoked(context.Background(), &models.Session{Base: models.Base{ID: "s1"}})
	if svcCalls != 1 || fnCalls != 1 || okCalls != 1 {
		t.Fatalf("calls: service=%d failing callback=%d healthy callback=%d, want 1 each", svcCalls, fnCalls, okCalls)
	}
	if !errors.Is(err, errSvc) || !errors.Is(err, errFn) {
		t.Fatalf("err = %v, want both failures joined", err)
	}

	// Step 3: no failures means a nil error
	ok := plugins.NewHookRegistry()
	ok.OnSessionRevoked(func(context.Context, *models.Session) error { return nil })
	if err := ok.TriggerSessionRevoked(context.Background(), &models.Session{}); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestTriggerUserDeleted_RunsAllHooksAndJoinsErrors(t *testing.T) {
	r := plugins.NewHookRegistry()
	errSvc, errFn := errors.New("service hook failed"), errors.New("callback failed")
	var svcCalls, fnCalls, okCalls int
	r.Register(failingHookService{err: errSvc, calls: &svcCalls})
	r.OnUserDeleted(func(context.Context, string) error { fnCalls++; return errFn })
	r.OnUserDeleted(func(context.Context, string) error { okCalls++; return nil })

	err := r.TriggerUserDeleted(context.Background(), "u1")
	if svcCalls != 1 || fnCalls != 1 || okCalls != 1 {
		t.Fatalf("calls: service=%d failing callback=%d healthy callback=%d, want 1 each", svcCalls, fnCalls, okCalls)
	}
	if !errors.Is(err, errSvc) || !errors.Is(err, errFn) {
		t.Fatalf("err = %v, want both failures joined", err)
	}
}
