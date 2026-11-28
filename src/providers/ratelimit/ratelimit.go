// Package ratelimit implements better-auth's fixed-window rate limiter: requests are counted per
// "<client ip>|<path>" key inside a window, stored in secondary storage when configured or in memory.
//
// Concurrency: there is no limiter-wide lock around storage I/O. In memory, a short map lock guards the
// counters (no I/O happens under it). With a store that implements sec_storage.AtomicUpdater (memory,
// Redis) each request is one atomic read-modify-write of its key, which is also correct across processes.
// Other stores get a per-key lock: requests for one key are serialised in this process, different keys
// proceed in parallel (several processes sharing such a store can still undercount).
//
// Store errors: by default the limiter fails closed (the request is refused and the error logged), so a
// storage outage can't silently switch off brute-force protection. WithFailOpen(true) lets requests
// through instead (still logged at error level).
package ratelimit

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync"
	"time"

	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
)

// Rule limits a path to Max requests per Window (better-auth's { window, max }).
type Rule struct {
	Window time.Duration
	Max    int
}

// Valid reports whether the rule limits anything.
func (r Rule) Valid() bool { return r.Window > 0 && r.Max > 0 }

// bucket is one window's counter, stored as JSON so every storage backend can hold it.
type bucket struct {
	Count       int   `json:"count"`
	LastRequest int64 `json:"lastRequest"` // unix ms of the window start
}

// memBucket is an in-memory bucket plus the end of its window (for pruning).
type memBucket struct {
	bucket
	expiresAt int64 // unix ms
}

// pruneInterval is how often expired in-memory buckets are swept (on the next request after it elapsed).
const pruneInterval = time.Minute

// Limiter counts requests per key.
type Limiter struct {
	store    sec_storage.SecondaryStorage
	now      func() time.Time
	failOpen bool

	// in-memory counters (store == nil)
	mu        sync.Mutex
	mem       map[string]memBucket
	lastPrune int64

	// per-key locks for stores without AtomicUpdater
	locks keyLocks
}

// New returns a limiter that uses store when it is non-nil and process memory otherwise.
func New(store sec_storage.SecondaryStorage) *Limiter {
	return &Limiter{store: store, now: time.Now, mem: map[string]memBucket{}, locks: keyLocks{m: map[string]*keyLock{}}}
}

// WithClock overrides the clock (tests).
func (l *Limiter) WithClock(now func() time.Time) *Limiter {
	l.now = now
	return l
}

// WithFailOpen selects what happens when the store fails: false (the default) refuses the request,
// true lets it through. Both log the error.
func (l *Limiter) WithFailOpen(failOpen bool) *Limiter {
	l.failOpen = failOpen
	return l
}

// Allow records one request for key under rule. It reports whether the request may proceed and,
// when it may not, how many seconds the client should wait (better-auth's X-Retry-After).
func (l *Limiter) Allow(ctx context.Context, key string, rule Rule) (bool, int) {
	if l == nil || !rule.Valid() {
		return true, 0
	}
	storeKey := "rate-limit:" + key
	// Step 1: pick the backend: process memory, an atomic store update, or a per-key locked get/set
	if l.store == nil {
		return l.allowMemory(storeKey, rule)
	}
	if up, ok := l.store.(sec_storage.AtomicUpdater); ok {
		return l.allowAtomic(ctx, up, storeKey, rule)
	}
	return l.allowLocked(ctx, storeKey, rule)
}

// decide applies the fixed-window rule to the current bucket (found=false: none) at now (unix ms). It
// returns the next bucket, its remaining lifetime, and the verdict.
func decide(b bucket, found bool, now int64, rule Rule) (next bucket, ttl time.Duration, ok bool, retry int) {
	windowMs := rule.Window.Milliseconds()
	// Step 1: a new window starts when there is none or the old one is over
	if !found || now-b.LastRequest > windowMs {
		return bucket{Count: 1, LastRequest: now}, rule.Window, true, 0
	}
	remaining := time.Duration(b.LastRequest+windowMs-now) * time.Millisecond
	if remaining <= 0 {
		remaining = time.Second
	}
	// Step 2: inside the window: refuse once the budget is spent
	if b.Count >= rule.Max {
		retry = int((b.LastRequest + windowMs - now + 999) / 1000)
		if retry < 1 {
			retry = 1
		}
		return b, remaining, false, retry
	}
	// Step 3: count the request
	b.Count++
	return b, remaining, true, 0
}

// allowMemory counts in process memory; the map lock is held only for the arithmetic.
func (l *Limiter) allowMemory(key string, rule Rule) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UnixMilli()
	// Step 1: sweep expired buckets now and then so the map does not grow without bound
	if now-l.lastPrune >= pruneInterval.Milliseconds() {
		l.pruneLocked(now)
	}
	// Step 2: apply the rule to this key's bucket
	cur, found := l.mem[key]
	next, ttl, ok, retry := decide(cur.bucket, found, now, rule)
	l.mem[key] = memBucket{bucket: next, expiresAt: now + ttl.Milliseconds()}
	return ok, retry
}

// pruneLocked drops every bucket whose window is over (l.mu held).
func (l *Limiter) pruneLocked(now int64) {
	for k, v := range l.mem {
		if v.expiresAt <= now {
			delete(l.mem, k)
		}
	}
	l.lastPrune = now
}

// Prune drops expired in-memory buckets right away (Allow also does it once per pruneInterval).
func (l *Limiter) Prune() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(l.now().UnixMilli())
}

// MemoryBuckets returns how many in-memory buckets are held (tests and metrics).
func (l *Limiter) MemoryBuckets() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.mem)
}

// allowAtomic counts with one atomic read-modify-write of the store key.
func (l *Limiter) allowAtomic(ctx context.Context, up sec_storage.AtomicUpdater, key string, rule Rule) (bool, int) {
	now := l.now().UnixMilli()
	var ok bool
	var retry int
	// Step 1: the update function may run more than once (optimistic retries); the last run's verdict wins
	err := up.Update(ctx, key, func(current any, exists bool) (any, time.Duration, bool) {
		b, found := decodeBucket(current, exists)
		next, ttl, allowed, wait := decide(b, found, now, rule)
		ok, retry = allowed, wait
		data, _ := json.Marshal(next)
		return string(data), ttl, false
	})
	// Step 2: a store failure is refused (or let through with fail-open)
	if err != nil {
		return l.storeFailure(key, err, rule)
	}
	return ok, retry
}

// allowLocked counts with get + set under a per-key lock (stores without AtomicUpdater).
func (l *Limiter) allowLocked(ctx context.Context, key string, rule Rule) (bool, int) {
	// Step 1: serialise this key only; other keys don't wait for this key's store round trips
	unlock := l.locks.lock(key)
	defer unlock()
	// Step 2: load the current window
	raw, exists, err := l.store.Get(ctx, key)
	if err != nil {
		return l.storeFailure(key, err, rule)
	}
	b, found := decodeBucket(raw, exists)
	// Step 3: apply the rule and store the new count (also on refusal, which keeps the window as is)
	next, ttl, ok, retry := decide(b, found, l.now().UnixMilli(), rule)
	if !ok {
		return false, retry
	}
	data, _ := json.Marshal(next)
	if err := l.store.Set(ctx, key, string(data), ttl); err != nil {
		return l.storeFailure(key, err, rule)
	}
	return true, 0
}

// storeFailure logs a store error and applies the fail-open / fail-closed policy.
func (l *Limiter) storeFailure(key string, err error, rule Rule) (bool, int) {
	if l.failOpen {
		slog.Error("ratelimit: store error; letting the request through (fail-open)", "key", key, "error", err)
		return true, 0
	}
	slog.Error("ratelimit: store error; refusing the request (fail-closed)", "key", key, "error", err)
	retry := int(rule.Window / time.Second)
	if retry < 1 {
		retry = 1
	}
	return false, retry
}

// decodeBucket parses a stored bucket (string or []byte JSON).
func decodeBucket(raw any, exists bool) (bucket, bool) {
	var b bucket
	if !exists || raw == nil {
		return b, false
	}
	var data []byte
	switch v := raw.(type) {
	case string:
		data = []byte(v)
	case []byte:
		data = v
	default:
		return b, false
	}
	if json.Unmarshal(data, &b) != nil {
		return b, false
	}
	return b, true
}

// keyLocks hands out one mutex per key, dropped again when nobody holds or waits for it.
type keyLocks struct {
	mu sync.Mutex
	m  map[string]*keyLock
}

type keyLock struct {
	mu   sync.Mutex
	refs int
}

// lock locks key and returns its unlock function.
func (k *keyLocks) lock(key string) func() {
	// Step 1: find or create the key's lock and take a reference
	k.mu.Lock()
	kl := k.m[key]
	if kl == nil {
		kl = &keyLock{}
		k.m[key] = kl
	}
	kl.refs++
	k.mu.Unlock()
	// Step 2: lock it; the returned function unlocks and drops the reference
	kl.mu.Lock()
	return func() {
		kl.mu.Unlock()
		k.mu.Lock()
		kl.refs--
		if kl.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}

// RetryAfterHeader formats seconds for the X-Retry-After header.
func RetryAfterHeader(seconds int) string { return strconv.Itoa(seconds) }
