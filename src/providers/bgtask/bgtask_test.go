package bgtask

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type ctxKey string

// TestGo_RunsInBackgroundWithDetachedContext: Go returns before the task finishes, the task keeps the
// caller's context values, and cancelling the caller's context does not cancel the task.
func TestGo_RunsInBackgroundWithDetachedContext(t *testing.T) {
	r := New(2, time.Second)
	parent, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey("k"), "v"))
	release := make(chan struct{})
	var gotValue any
	var ctxErr error
	r.Go(parent, "t", func(ctx context.Context) error {
		<-release
		gotValue, ctxErr = ctx.Value(ctxKey("k")), ctx.Err()
		return nil
	})
	cancel() // the request is over
	close(release)
	r.Wait()
	if gotValue != "v" {
		t.Fatalf("context value lost: %v", gotValue)
	}
	if ctxErr != nil {
		t.Fatalf("a cancelled parent must not cancel the task: %v", ctxErr)
	}
}

// TestGo_TimeoutAppliesToTask: a task that waits for its context is stopped by the Runner's timeout.
func TestGo_TimeoutAppliesToTask(t *testing.T) {
	r := New(1, 50*time.Millisecond)
	var err error
	r.Go(context.Background(), "t", func(ctx context.Context) error {
		<-ctx.Done()
		err = ctx.Err()
		return err
	})
	r.Wait()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("task ctx error = %v, want deadline exceeded", err)
	}
}

// TestGo_PanicAndErrorAreContained: neither a panic nor an error escapes, and the worker slot is freed.
func TestGo_PanicAndErrorAreContained(t *testing.T) {
	r := New(1, time.Second)
	r.Go(context.Background(), "panics", func(context.Context) error { panic("boom") })
	r.Wait()
	r.Go(context.Background(), "errors", func(context.Context) error { return errors.New("nope") })
	r.Wait()
	var ran atomic.Bool
	r.Go(context.Background(), "after", func(context.Context) error { ran.Store(true); return nil })
	r.Wait()
	if !ran.Load() {
		t.Fatal("a task after a panic must still run")
	}
}

// TestGo_BoundedWorkersRunInlineWhenFull: with every slot busy the next task runs in the caller's goroutine
// (back-pressure) instead of being dropped or spawning an extra goroutine.
func TestGo_BoundedWorkersRunInlineWhenFull(t *testing.T) {
	r := New(1, time.Second)
	release := make(chan struct{})
	started := make(chan struct{})
	r.Go(context.Background(), "busy", func(context.Context) error { close(started); <-release; return nil })
	<-started
	var inline atomic.Bool
	r.Go(context.Background(), "overflow", func(context.Context) error { inline.Store(true); return nil })
	if !inline.Load() {
		t.Fatal("overflow task must have run inline before Go returned")
	}
	close(release)
	r.Wait()
}
