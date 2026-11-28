package plugins_test

// Phase 6.6: the lifecycle triggers copy the hook lists before running callbacks, so no lock is held while
// user code runs. A callback that registers another hook (which needs the write lock) used to deadlock.

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/plugins"
	"github.com/better-go-auth/goauth/src/providers/token"
)

// registeringService registers a new HookService from inside every hook it implements.
type registeringService struct {
	plugins.DefaultHookService
	reg      plugins.HookRegistry
	register func()
}

func (s registeringService) BeforeUserCreate(context.Context, *models.User) error {
	s.register()
	return nil
}

// TestTriggers_CallbackMayRegisterHooks: for every lifecycle trigger, a callback (and a HookService) that
// registers more hooks returns instead of deadlocking, hooks added during a trigger do not run in that
// trigger (the list was snapshotted) and do run in the next one. Run with -race.
func TestTriggers_CallbackMayRegisterHooks(t *testing.T) {
	ctx := context.Background()
	user := &models.User{}
	session := &models.Session{}
	claims := &token.CustomClaims{}

	cases := []struct {
		name string
		// onFirst registers the callback that registers a second callback (counted in late)
		onFirst func(r plugins.HookRegistry, register func())
		// onLate registers the late callback
		onLate  func(r plugins.HookRegistry, late func())
		trigger func(r plugins.HookRegistry)
	}{
		{"BeforeUserCreate",
			func(r plugins.HookRegistry, f func()) {
				r.OnBeforeUserCreate(func(context.Context, *models.User) error { f(); return nil })
			},
			func(r plugins.HookRegistry, f func()) {
				r.OnBeforeUserCreate(func(context.Context, *models.User) error { f(); return nil })
			},
			func(r plugins.HookRegistry) { _ = r.TriggerBeforeUserCreate(ctx, user) }},
		{"AfterUserCreate",
			func(r plugins.HookRegistry, f func()) {
				r.OnAfterUserCreate(func(context.Context, *models.User) error { f(); return nil })
			},
			func(r plugins.HookRegistry, f func()) {
				r.OnAfterUserCreate(func(context.Context, *models.User) error { f(); return nil })
			},
			func(r plugins.HookRegistry) { _ = r.TriggerAfterUserCreate(ctx, user) }},
		{"UserDeleted",
			func(r plugins.HookRegistry, f func()) {
				r.OnUserDeleted(func(context.Context, string) error { f(); return nil })
			},
			func(r plugins.HookRegistry, f func()) {
				r.OnUserDeleted(func(context.Context, string) error { f(); return nil })
			},
			func(r plugins.HookRegistry) { _ = r.TriggerUserDeleted(ctx, "u") }},
		{"UserBanned",
			func(r plugins.HookRegistry, f func()) {
				r.OnUserBanned(func(context.Context, string, *string) error { f(); return nil })
			},
			func(r plugins.HookRegistry, f func()) {
				r.OnUserBanned(func(context.Context, string, *string) error { f(); return nil })
			},
			func(r plugins.HookRegistry) { _ = r.TriggerUserBanned(ctx, "u", nil) }},
		{"BeforeSessionCreate",
			func(r plugins.HookRegistry, f func()) {
				r.OnBeforeSessionCreate(func(context.Context, *models.Session, *token.CustomClaims) error { f(); return nil })
			},
			func(r plugins.HookRegistry, f func()) {
				r.OnBeforeSessionCreate(func(context.Context, *models.Session, *token.CustomClaims) error { f(); return nil })
			},
			func(r plugins.HookRegistry) { _ = r.TriggerBeforeSessionCreate(ctx, session, claims) }},
		{"SessionRevoked",
			func(r plugins.HookRegistry, f func()) {
				r.OnSessionRevoked(func(context.Context, *models.Session) error { f(); return nil })
			},
			func(r plugins.HookRegistry, f func()) {
				r.OnSessionRevoked(func(context.Context, *models.Session) error { f(); return nil })
			},
			func(r plugins.HookRegistry) { _ = r.TriggerSessionRevoked(ctx, session) }},
		{"ActiveOrgChanged",
			func(r plugins.HookRegistry, f func()) {
				r.OnActiveOrgChanged(func(context.Context, string, string) error { f(); return nil })
			},
			func(r plugins.HookRegistry, f func()) {
				r.OnActiveOrgChanged(func(context.Context, string, string) error { f(); return nil })
			},
			func(r plugins.HookRegistry) { _ = r.TriggerActiveOrgChanged(ctx, "u", "o") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := plugins.NewHookRegistry()
			var late atomic.Int64
			var once sync.Once
			// Step 1: the first callback registers a late callback (once) while the trigger is running
			tc.onFirst(r, func() { once.Do(func() { tc.onLate(r, func() { late.Add(1) }) }) })

			// Step 2: the trigger must return (a deadlock would hang the goroutine; fail after a timeout)
			run := func() {
				done := make(chan struct{})
				go func() { defer close(done); tc.trigger(r) }()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("trigger deadlocked: a callback that registers a hook never returned")
				}
			}
			run()
			if got := late.Load(); got != 0 {
				t.Fatalf("a hook registered during the trigger ran in that trigger (%d times); the list must be a snapshot", got)
			}
			// Step 3: the next trigger runs it
			run()
			if got := late.Load(); got != 1 {
				t.Fatalf("late hook ran %d times in the second trigger, want 1", got)
			}
		})
	}

	// a HookService that registers another service from inside its hook
	t.Run("HookService registers a service", func(t *testing.T) {
		r := plugins.NewHookRegistry()
		r.Register(registeringService{reg: r, register: func() { r.Register(&plugins.DefaultHookService{}) }})
		done := make(chan struct{})
		go func() { defer close(done); _ = r.TriggerBeforeUserCreate(ctx, user) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("deadlock: a HookService that registers a service never returned")
		}
	})
}
