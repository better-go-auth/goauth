package pluginkit_test

// Kit.Deliver: plugin message sends (SMS, magic link, OTP, invitation) follow GoAuth.SendEmailAsync like the
// core email sends do.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/plugins/pluginkit"
	"github.com/better-go-auth/goauth/src/providers/bgtask"
)

func deliverKit(sync bool) *pluginkit.Kit {
	conf := config.AuthConfig{}
	if sync {
		conf.GoAuth.SendEmailAsync = config.SyncEmail()
	}
	return &pluginkit.Kit{Conf: conf, Mail: bgtask.New(0, 0)}
}

func TestDeliver_AsyncSlowSenderDoesNotDelayRequest(t *testing.T) {
	kit := deliverKit(false)
	release := make(chan struct{})
	var done atomic.Bool
	start := time.Now()
	err := kit.Deliver(context.Background(), "test", nil, func(context.Context, *http.Request) error {
		<-release
		done.Store(true)
		return nil
	})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if time.Since(start) > time.Second || done.Load() {
		t.Fatalf("Deliver waited for the slow sender")
	}
	// the send still happens once it is released
	close(release)
	kit.WaitForEmails()
	if !done.Load() {
		t.Fatal("background send did not run")
	}
}

func TestDeliver_AsyncFailingSenderDoesNotFailRequest(t *testing.T) {
	kit := deliverKit(false)
	var called atomic.Bool
	err := kit.Deliver(context.Background(), "test", nil, func(context.Context, *http.Request) error {
		called.Store(true)
		return errors.New("smtp down")
	})
	if err != nil {
		t.Fatalf("a failing background sender must not fail the request, got %v", err)
	}
	kit.WaitForEmails()
	if !called.Load() {
		t.Fatal("sender was not called")
	}
}

func TestDeliver_AsyncDetachesRequestContext(t *testing.T) {
	kit := deliverKit(false)
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(ctx)
	gate := make(chan struct{})
	var sendErr, reqErr atomic.Value
	_ = kit.Deliver(ctx, "test", req, func(bg context.Context, r *http.Request) error {
		<-gate
		if err := bg.Err(); err != nil {
			sendErr.Store(err)
		}
		if err := r.Context().Err(); err != nil {
			reqErr.Store(err)
		}
		return nil
	})
	// the request finishes (its context is cancelled) before the sender runs
	cancel()
	close(gate)
	kit.WaitForEmails()
	if v := sendErr.Load(); v != nil {
		t.Fatalf("sender context was cancelled with the request: %v", v)
	}
	if v := reqErr.Load(); v != nil {
		t.Fatalf("request handed to the sender was cancelled with the request: %v", v)
	}
}

func TestDeliver_SyncReturnsSenderError(t *testing.T) {
	kit := deliverKit(true)
	want := errors.New("smtp down")
	if err := kit.Deliver(context.Background(), "test", nil, func(context.Context, *http.Request) error { return want }); !errors.Is(err, want) {
		t.Fatalf("sync Deliver = %v, want the sender error", err)
	}
	// and the send ran inline, before Deliver returned
	var ran bool
	_ = kit.Deliver(context.Background(), "test", nil, func(context.Context, *http.Request) error { ran = true; return nil })
	if !ran {
		t.Fatal("sync send did not run inline")
	}
}
