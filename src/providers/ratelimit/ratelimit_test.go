package ratelimit

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
	"github.com/better-go-auth/goauth/src/providers/sec-storage/memory"
)

func TestAllowFixedWindow(t *testing.T) {
	store, err := memory.NewSecondaryStorage()
	if err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]*Limiter{"memory": New(nil), "secondary": New(store)} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			l.WithClock(func() time.Time { return now })
			rule := Rule{Window: 10 * time.Second, Max: 3}
			ctx := context.Background()

			// the first Max requests pass
			for i := 0; i < 3; i++ {
				if ok, _ := l.Allow(ctx, "1.2.3.4|/x", rule); !ok {
					t.Fatalf("request %d should pass", i+1)
				}
			}
			// the next one is refused with a retry hint inside the window
			ok, retry := l.Allow(ctx, "1.2.3.4|/x", rule)
			if ok || retry < 1 || retry > 10 {
				t.Fatalf("4th request: ok=%v retry=%d", ok, retry)
			}
			// other keys are independent
			if ok, _ := l.Allow(ctx, "5.6.7.8|/x", rule); !ok {
				t.Fatal("other ip should pass")
			}
			// a new window resets the budget
			now = now.Add(11 * time.Second)
			if ok, _ := l.Allow(ctx, "1.2.3.4|/x", rule); !ok {
				t.Fatal("new window should pass")
			}
		})
	}
}

func TestInvalidRuleAllowsEverything(t *testing.T) {
	l := New(nil)
	for i := 0; i < 100; i++ {
		if ok, _ := l.Allow(context.Background(), "k", Rule{}); !ok {
			t.Fatal("zero rule must not limit")
		}
	}
	var nilLimiter *Limiter
	if ok, _ := nilLimiter.Allow(context.Background(), "k", Rule{Window: time.Second, Max: 1}); !ok {
		t.Fatal("nil limiter must not limit")
	}
}

// ─── Phase 4.5 (N9, C6): per-key / atomic counting, fail-closed, pruning ─────

// plainStore hides the AtomicUpdater capability of the memory store (exercises the per-key lock path).
type plainStore struct{ sec_storage.SecondaryStorage }

// errStore fails every operation.
type errStore struct{}

var errBoom = errors.New("store down")

func (errStore) Get(context.Context, string) (any, bool, error)               { return nil, false, errBoom }
func (errStore) GetAndDeleteCtx(context.Context, string) (any, error)         { return nil, errBoom }
func (errStore) Set(context.Context, string, any, time.Duration) error        { return errBoom }
func (errStore) Exists(context.Context, string) (bool, error)                 { return false, errBoom }
func (errStore) Delete(context.Context, string) error                         { return errBoom }
func (errStore) Update(context.Context, string, sec_storage.UpdateFunc) error { return errBoom }

// slowStore delays Get of keys containing "slow" (a slow network round trip).
type slowStore struct {
	sec_storage.SecondaryStorage
	delay time.Duration
}

func (s slowStore) Get(ctx context.Context, key string) (any, bool, error) {
	if strings.Contains(key, "slow") {
		time.Sleep(s.delay)
	}
	return s.SecondaryStorage.Get(ctx, key)
}

// backends returns a fresh limiter per storage path: process memory, an AtomicUpdater store, and a
// store without it (per-key lock).
func backends(t *testing.T) map[string]func() *Limiter {
	t.Helper()
	return map[string]func() *Limiter{
		"memory": func() *Limiter { return New(nil) },
		"atomic-store": func() *Limiter {
			return New(memory.New())
		},
		"plain-store": func() *Limiter {
			return New(plainStore{memory.New()})
		},
	}
}

// TestAllow_ConcurrentNeverExceedsMax: many parallel requests on one key let exactly Max through.
func TestAllow_ConcurrentNeverExceedsMax(t *testing.T) {
	for name, mk := range backends(t) {
		t.Run(name, func(t *testing.T) {
			l := mk()
			rule := Rule{Window: time.Minute, Max: 10}
			var allowed atomic.Int64
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < 100; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if ok, _ := l.Allow(context.Background(), "1.2.3.4|/x", rule); ok {
						allowed.Add(1)
					}
				}()
			}
			close(start)
			wg.Wait()
			if got := allowed.Load(); got != int64(rule.Max) {
				t.Fatalf("%d requests allowed, want exactly %d", got, rule.Max)
			}
		})
	}
}

// TestAllow_PerKeyIsolation: exhausting one key does not affect another, on every backend.
func TestAllow_PerKeyIsolation(t *testing.T) {
	for name, mk := range backends(t) {
		t.Run(name, func(t *testing.T) {
			l := mk()
			rule := Rule{Window: time.Minute, Max: 2}
			ctx := context.Background()
			for i := 0; i < 5; i++ {
				l.Allow(ctx, "a|/x", rule)
			}
			if ok, _ := l.Allow(ctx, "a|/x", rule); ok {
				t.Fatal("key a must be limited")
			}
			for i := 0; i < 2; i++ {
				if ok, _ := l.Allow(ctx, "b|/x", rule); !ok {
					t.Fatalf("key b request %d refused", i+1)
				}
			}
			if ok, _ := l.Allow(ctx, "a|/y", rule); !ok {
				t.Fatal("same client on another path must pass")
			}
		})
	}
}

// TestAllow_StoreErrorFailsClosed: a failing store refuses requests by default and lets them through
// with WithFailOpen(true); both for AtomicUpdater stores and plain ones.
func TestAllow_StoreErrorFailsClosed(t *testing.T) {
	rule := Rule{Window: 10 * time.Second, Max: 100}
	stores := map[string]sec_storage.SecondaryStorage{"atomic": errStore{}, "plain": plainStore{errStore{}}}
	for name, store := range stores {
		t.Run(name+"/fail-closed", func(t *testing.T) {
			ok, retry := New(store).Allow(context.Background(), "k", rule)
			if ok || retry < 1 {
				t.Fatalf("store error must refuse: ok=%v retry=%d", ok, retry)
			}
		})
		t.Run(name+"/fail-open", func(t *testing.T) {
			if ok, _ := New(store).WithFailOpen(true).Allow(context.Background(), "k", rule); !ok {
				t.Fatal("fail-open must let the request through")
			}
		})
	}
}

// TestAllow_PrunesExpiredMemoryBuckets: in-memory buckets of finished windows are dropped.
func TestAllow_PrunesExpiredMemoryBuckets(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := New(nil).WithClock(func() time.Time { return now })
	rule := Rule{Window: 10 * time.Second, Max: 3}
	for i := 0; i < 500; i++ {
		l.Allow(context.Background(), "ip-"+strconv.Itoa(i)+"|/x", rule)
	}
	if n := l.MemoryBuckets(); n != 500 {
		t.Fatalf("buckets = %d, want 500", n)
	}
	// Step 1: inside the window nothing is pruned
	l.Prune()
	if n := l.MemoryBuckets(); n != 500 {
		t.Fatalf("live buckets pruned: %d left", n)
	}
	// Step 2: after the window and the prune interval, the next request sweeps the old buckets
	now = now.Add(pruneInterval + rule.Window)
	l.Allow(context.Background(), "new|/x", rule)
	if n := l.MemoryBuckets(); n != 1 {
		t.Fatalf("expired buckets kept: %d left, want 1", n)
	}
}

// TestAllow_NoGlobalLockAcrossSlowStore: while one key waits on a slow store round trip, other keys are
// served without waiting for it.
func TestAllow_NoGlobalLockAcrossSlowStore(t *testing.T) {
	const delay = 300 * time.Millisecond
	l := New(slowStore{SecondaryStorage: plainStore{memory.New()}, delay: delay})
	rule := Rule{Window: time.Minute, Max: 100}
	ctx := context.Background()
	// Step 1: start a request on the slow key
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		l.Allow(ctx, "slow|/x", rule)
	}()
	time.Sleep(20 * time.Millisecond) // let it reach the store
	// Step 2: requests on other keys finish well before the slow one
	begin := time.Now()
	for i := 0; i < 5; i++ {
		if ok, _ := l.Allow(ctx, "fast-"+strconv.Itoa(i)+"|/x", rule); !ok {
			t.Fatal("fast key refused")
		}
	}
	if elapsed := time.Since(begin); elapsed > delay/2 {
		t.Fatalf("fast keys waited %v behind the slow store call", elapsed)
	}
	select {
	case <-slowDone:
		t.Fatal("slow request finished too early; the test did not exercise the overlap")
	default:
	}
	<-slowDone
}
