package config

// Phase 6.4 regression tests (A §3.8a): RefreshCache.UpdateAge is only defaulted for an enabled refresh,
// SetDefaults recomputes the cached secure/domain values, and Validate rejects an impossible password
// length window and a non-http(s) BaseURL.

import (
	"strings"
	"testing"
	"time"
)

func boolPtr(b bool) *bool { return &b }

func TestSetDefaults_RefreshCacheUpdateAgeOnlyWhenEnabled(t *testing.T) {
	cases := []struct {
		name           string
		refresh        *CookieCacheRefresh
		wantEnabled    bool
		wantUpdateAge  time.Duration
		wantEffectiveU time.Duration
	}{
		{"no refresh config", nil, false, 0, 0},
		{"refresh present but disabled", &CookieCacheRefresh{}, false, 0, 0},
		{"refresh enabled, default window", &CookieCacheRefresh{Enabled: true}, true, time.Minute, time.Minute},
		{"explicit UpdateAge is kept", &CookieCacheRefresh{UpdateAge: 30 * time.Second}, true, 30 * time.Second, 30 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := AuthConfig{Secret: "app-secret", BaseURL: "http://localhost:3000"}
			c.Session.CookieCache = &CookieCache{Enabled: boolPtr(true), RefreshCache: tc.refresh}
			c.SetDefaults()
			cc := c.Session.CookieCache
			if got := cc.IsRefreshEnabled(); got != tc.wantEnabled {
				t.Fatalf("IsRefreshEnabled = %v, want %v", got, tc.wantEnabled)
			}
			if tc.refresh != nil && cc.RefreshCache.UpdateAge != tc.wantUpdateAge {
				t.Fatalf("UpdateAge = %s, want %s", cc.RefreshCache.UpdateAge, tc.wantUpdateAge)
			}
			if tc.wantEnabled && cc.RefreshUpdateAge() != tc.wantEffectiveU {
				t.Fatalf("RefreshUpdateAge = %s, want %s", cc.RefreshUpdateAge(), tc.wantEffectiveU)
			}
		})
	}
}

func TestSetDefaults_CachedSecureAndDomainAreRecomputed(t *testing.T) {
	c := AuthConfig{Secret: "app-secret", BaseURL: "http://example.com"}
	c.SetDefaults()
	if c.SecureCookiesCached() || c.CookieDomainCached() != "" {
		t.Fatalf("first SetDefaults: secure=%v domain=%q", c.SecureCookiesCached(), c.CookieDomainCached())
	}

	// the deployment moves to https with cross-subdomain cookies, then SetDefaults runs again
	c.BaseURL = "https://app.example.com"
	c.Advanced.CrossSubDomainCookies = CrossSubDomainCookies{Enabled: true}
	c.SetDefaults()
	if !c.SecureCookiesCached() {
		t.Error("secure flag still cached from the first SetDefaults")
	}
	if got := c.CookieDomainCached(); got != "app.example.com" {
		t.Errorf("cookie domain = %q, want app.example.com (stale cache)", got)
	}

	// an explicit override wins as well
	c.Advanced.UseSecureCookies = boolPtr(false)
	c.SetDefaults()
	if c.SecureCookiesCached() {
		t.Error("UseSecureCookies=false ignored after a repeated SetDefaults")
	}
}

func TestValidate_PasswordLengthAndBaseURL(t *testing.T) {
	t.Setenv(SecretEnvVar, "")
	cases := []struct {
		name    string
		mutate  func(*AuthConfig)
		wantErr string // "" = valid
	}{
		{"defaults are valid", func(*AuthConfig) {}, ""},
		{"min equals max", func(c *AuthConfig) {
			c.EmailAndPassword.MinPasswordLength, c.EmailAndPassword.MaxPasswordLength = 10, 10
		}, ""},
		{"min above max", func(c *AuthConfig) {
			c.EmailAndPassword.MinPasswordLength, c.EmailAndPassword.MaxPasswordLength = 20, 10
		}, "MinPasswordLength"},
		{"min above the default max", func(c *AuthConfig) { c.EmailAndPassword.MinPasswordLength = 200 }, "MinPasswordLength"},
		{"https base url", func(c *AuthConfig) { c.BaseURL = "https://auth.example.com" }, ""},
		{"ftp base url", func(c *AuthConfig) { c.BaseURL = "ftp://auth.example.com" }, "http or https"},
		{"javascript-style base url", func(c *AuthConfig) { c.BaseURL = "javascript://auth.example.com" }, "http or https"},
		{"file base url", func(c *AuthConfig) { c.BaseURL = "file://host/path" }, "http or https"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := AuthConfig{Secret: "a-secret-that-is-long-enough-123456", BaseURL: "http://localhost:3000"}
			tc.mutate(&c)
			c.SetDefaults()
			err := c.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}
