package cookies_test

// Phase 2, item 2.6 (finding A HIGH-03): the session_data cookie cache never outlives the session it caches.

import (
	"fmt"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/providers/cookies"
)

// cacheManager returns a cookie manager with a 5 minute cookie cache using strategy, and a settable clock.
func cacheManager(t *testing.T, strategy config.CookieCacheStrategy) (*cookies.Manager, *time.Time) {
	t.Helper()
	cfg := config.AuthConfig{
		Secret:  "secret-thirty-two-chars-long-abc!",
		BaseURL: "http://127.0.0.1:8080",
		Session: config.Session{
			ExpiresIn:   7 * 24 * time.Hour,
			CookieCache: &config.CookieCache{Enabled: boolPtr(true), MaxAge: 5 * time.Minute, Strategy: strategy, Version: "1"},
		},
	}
	cfg.SetDefaults()
	m := cookies.New(cfg)
	now := time.Now()
	m.SetClock(func() time.Time { return now })
	return m, &now
}

// sessionExpiringIn returns the sample session with ExpiresAt = now + d.
func sessionExpiringIn(now time.Time, d time.Duration) *dtos.SessionWithUser {
	sw := sampleSessionWithUser()
	sw.Session.ExpiresAt = dtos.Time(now.Add(d))
	return sw
}

var allStrategies = []config.CookieCacheStrategy{config.CookieCacheStrategyCompact, config.CookieCacheStrategyJwt, config.CookieCacheStrategyJwe}

// TestCookieCache_RejectsPayloadOfExpiredSession is the HIGH-03.1 regression: before the fix a session_data
// cookie stayed valid for the whole MaxAge even after the cached session itself had expired.
func TestCookieCache_RejectsPayloadOfExpiredSession(t *testing.T) {
	for _, strategy := range allStrategies {
		t.Run(string(strategy), func(t *testing.T) {
			m, now := cacheManager(t, strategy)
			// Step 1: a cache cookie for a session that expires in one minute is readable now
			ck, err := m.CreateSessionDataCookie(sessionExpiringIn(*now, time.Minute), false)
			if err != nil {
				t.Fatal(err)
			}
			header := fmt.Sprintf("%s=%s", ck.Name, ck.Value)
			if _, err := m.ReadSessionData(header); err != nil {
				t.Fatalf("fresh cache rejected: %v", err)
			}
			// Step 2: after the session expired the cache is rejected (it is still inside MaxAge)
			*now = now.Add(90 * time.Second)
			if sw, err := m.ReadSessionData(header); err == nil {
				t.Fatalf("cache of an expired session accepted: %+v", sw.Session)
			}
		})
	}
}

// TestCookieCache_ExpiryIsCappedAtSessionExpiry: the cache's own expiry and the cookie Max-Age never exceed
// the session's remaining lifetime; an expired session gets no cache cookie.
func TestCookieCache_ExpiryIsCappedAtSessionExpiry(t *testing.T) {
	for _, strategy := range allStrategies {
		t.Run(string(strategy), func(t *testing.T) {
			m, now := cacheManager(t, strategy)
			// Step 1: 90 s of session left → Max-Age at most 90 s (not the 300 s MaxAge)
			ck, err := m.CreateSessionDataCookie(sessionExpiringIn(*now, 90*time.Second), false)
			if err != nil {
				t.Fatal(err)
			}
			if ck.MaxAge <= 0 || ck.MaxAge > 90 {
				t.Fatalf("Max-Age = %d, want 1..90", ck.MaxAge)
			}
			// Step 2: the payload expiry is capped too: unreadable once the session's time is up
			header := fmt.Sprintf("%s=%s", ck.Name, ck.Value)
			*now = now.Add(91 * time.Second)
			if _, err := m.ReadSessionData(header); err == nil {
				t.Fatal("cache readable after the session expired")
			}
			// Step 3: an already expired session gets no cache cookie
			if ck, err := m.CreateSessionDataCookie(sessionExpiringIn(*now, -time.Second), false); err == nil {
				t.Fatalf("cache cookie for an expired session: %+v", ck)
			}
			// Step 4: a long-lived session still gets the full MaxAge
			ck, err = m.CreateSessionDataCookie(sessionExpiringIn(*now, 24*time.Hour), false)
			if err != nil || ck.MaxAge != 300 {
				t.Fatalf("long-lived session: Max-Age = %v, %v; want 300", ck, err)
			}
		})
	}
}

// TestCookieCache_RefreshWindowUsesClock: ShouldRefreshCookieCache follows the manager clock, so the
// refresh window can be tested (and is computed from the capped expiry).
func TestCookieCache_RefreshWindowUsesClock(t *testing.T) {
	m, now := cacheManager(t, config.CookieCacheStrategyCompact)
	cc := &config.CookieCache{Enabled: boolPtr(true), MaxAge: 5 * time.Minute, Version: "1", RefreshCache: &config.CookieCacheRefresh{Enabled: true, UpdateAge: time.Minute}}
	cfg := config.AuthConfig{Secret: "secret-thirty-two-chars-long-abc!", BaseURL: "http://127.0.0.1:8080", Session: config.Session{CookieCache: cc}}
	cfg.SetDefaults()
	m = cookies.New(cfg)
	m.SetClock(func() time.Time { return *now })
	ck, err := m.CreateSessionDataCookie(sessionExpiringIn(*now, 24*time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	header := fmt.Sprintf("%s=%s", ck.Name, ck.Value)
	if m.ShouldRefreshCookieCache(header) {
		t.Fatal("fresh cache due for refresh")
	}
	*now = now.Add(4*time.Minute + time.Second)
	if !m.ShouldRefreshCookieCache(header) {
		t.Fatal("cache inside the refresh window not due")
	}
}
