// Package bgtask runs short side-effect tasks (sending an email) in the background, so a request's
// response time does not depend on a slow or failing mail server (a timing oracle for "does this
// account exist") and a mail outage cannot hold request goroutines.
package bgtask

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	// DefaultMaxWorkers bounds how many background tasks run at once.
	DefaultMaxWorkers = 64
	// DefaultTimeout bounds how long one background task may run.
	DefaultTimeout = 30 * time.Second
)

// Runner runs tasks on a bounded set of goroutines. The zero value is not usable; use New.
type Runner struct {
	sem     chan struct{}
	timeout time.Duration
	wg      sync.WaitGroup
}

// New returns a Runner that runs at most maxWorkers tasks at once (DefaultMaxWorkers when <= 0),
// each limited to timeout (DefaultTimeout when <= 0).
func New(maxWorkers int, timeout time.Duration) *Runner {
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxWorkers
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Runner{sem: make(chan struct{}, maxWorkers), timeout: timeout}
}

// Go runs fn in the background and returns immediately.
//
// Step 1: the context is detached from the request (its cancellation does not stop the task, which
// usually outlives the response) but keeps the request's values, and gets the Runner's timeout.
// Step 2: when every worker slot is busy the task runs in the caller's goroutine instead of being
// dropped, so a burst applies back-pressure rather than losing emails.
// Step 3: the error (or panic) of the task is logged; nobody is waiting for it.
func (r *Runner) Go(ctx context.Context, name string, fn func(ctx context.Context) error) {
	// Step 1: detach from the request
	taskCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.timeout)
	run := func() {
		defer cancel()
		// Step 3: log failures instead of returning them
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("goauth: background task panicked", "task", name, "panic", fmt.Sprint(rec))
			}
		}()
		if err := fn(taskCtx); err != nil {
			slog.Error("goauth: background task failed", "task", name, "error", err)
		}
	}
	// Step 2: take a worker slot, or run inline when none is free
	select {
	case r.sem <- struct{}{}:
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer func() { <-r.sem }()
			run()
		}()
	default:
		run()
	}
}

// Wait blocks until every task started so far has finished (used by tests and graceful shutdown).
func (r *Runner) Wait() { r.wg.Wait() }
