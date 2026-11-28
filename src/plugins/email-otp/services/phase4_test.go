package services

// Phase 4 unit tests: unbiased OTP digits (4.6) and the email-OTP rate limiter (4.5, C6).

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	emailotpconfig "github.com/better-go-auth/goauth/src/plugins/email-otp/config"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
	"github.com/better-go-auth/goauth/src/providers/sec-storage/memory"
)

// TestGenerateNumericCode_UniformDigits: every digit appears about equally often. With the old byte%10
// mapping, 0-5 come up 26/256 and 6-9 25/256 of the time; over 600k digits that is a ~4% gap, far outside
// the tolerance used here (the binomial standard deviation per digit is ~0.4%).
func TestGenerateNumericCode_UniformDigits(t *testing.T) {
	s := NewEmailOTPService(emailotpconfig.EmailOTPConfig{}, config.AuthConfig{}, nil, nil, nil, nil)
	var counts [10]int
	total := 0
	for i := 0; i < 100_000; i++ {
		code, err := s.generateNumericCode(6)
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != 6 {
			t.Fatalf("code %q has length %d", code, len(code))
		}
		for _, c := range code {
			if c < '0' || c > '9' {
				t.Fatalf("non-digit %q in %q", c, code)
			}
			counts[c-'0']++
			total++
		}
	}
	expected := float64(total) / 10
	for d, n := range counts {
		if dev := (float64(n) - expected) / expected; dev > 0.02 || dev < -0.02 {
			t.Fatalf("digit %d: %d occurrences, expected ~%.0f (%.2f%% off): %v", d, n, expected, dev*100, counts)
		}
	}
	// the old mapping makes 6-9 systematically rarer than 0-5
	if low, high := counts[6]+counts[7]+counts[8]+counts[9], counts[0]+counts[1]+counts[2]+counts[3]; float64(high-low)/float64(high) > 0.02 {
		t.Fatalf("digits 0-3 (%d) clearly more frequent than 6-9 (%d): biased sampling", high, low)
	}
}

// failingStore fails every operation (a secondary-storage outage).
type failingStore struct{}

var errStoreDown = errors.New("store down")

func (failingStore) Get(context.Context, string) (any, bool, error)        { return nil, false, errStoreDown }
func (failingStore) GetAndDeleteCtx(context.Context, string) (any, error)  { return nil, errStoreDown }
func (failingStore) Set(context.Context, string, any, time.Duration) error { return errStoreDown }
func (failingStore) Exists(context.Context, string) (bool, error)          { return false, errStoreDown }
func (failingStore) Delete(context.Context, string) error                  { return errStoreDown }
func (failingStore) Update(context.Context, string, sec_storage.UpdateFunc) error {
	return errStoreDown
}

func rateLimitedService(root config.AuthConfig) *EmailOTPService {
	enabled := true
	return NewEmailOTPService(emailotpconfig.EmailOTPConfig{
		RateLimit: emailotpconfig.EmailOTPRateLimitConfig{Enabled: &enabled, Window: time.Minute, Max: 3},
	}, root, nil, nil, nil, nil)
}

// TestCheckRateLimit_StoreErrorFailsClosed: a failing secondary storage refuses OTP requests (it used to
// let every request through), unless RateLimit.FailOpen is set.
func TestCheckRateLimit_StoreErrorFailsClosed(t *testing.T) {
	s := rateLimitedService(config.AuthConfig{})
	s.SetSecondaryStorage(failingStore{})
	if err := s.CheckRateLimit(context.Background(), "/sign-in/email-otp", "1.2.3.4"); !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("store error must refuse with TOO_MANY_REQUESTS, got %v", err)
	}
	open := rateLimitedService(config.AuthConfig{RateLimit: config.RateLimitOptions{FailOpen: true}})
	open.SetSecondaryStorage(failingStore{})
	if err := open.CheckRateLimit(context.Background(), "/sign-in/email-otp", "1.2.3.4"); err != nil {
		t.Fatalf("FailOpen must let the request through, got %v", err)
	}
}

// TestCheckRateLimit_ConcurrentNeverExceedsMax: parallel OTP requests from one client never get more than
// Max through, in memory and with secondary storage (the store path used to do get-then-set).
func TestCheckRateLimit_ConcurrentNeverExceedsMax(t *testing.T) {
	for name, store := range map[string]sec_storage.SecondaryStorage{"memory": nil, "secondary": memory.New()} {
		t.Run(name, func(t *testing.T) {
			s := rateLimitedService(config.AuthConfig{})
			if store != nil {
				s.SetSecondaryStorage(store)
			}
			var ok atomic.Int64
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < 50; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if s.CheckRateLimit(context.Background(), "/sign-in/email-otp", "1.2.3.4") == nil {
						ok.Add(1)
					}
				}()
			}
			close(start)
			wg.Wait()
			if got := ok.Load(); got != 3 {
				t.Fatalf("%d requests allowed, want 3", got)
			}
			// another client is unaffected
			if err := s.CheckRateLimit(context.Background(), "/sign-in/email-otp", "5.6.7.8"); err != nil {
				t.Fatalf("other client refused: %v", err)
			}
		})
	}
}
