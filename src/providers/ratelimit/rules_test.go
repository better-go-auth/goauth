package ratelimit

import (
	"testing"
	"time"
)

func TestResolver_Resolve(t *testing.T) {
	routeRule := &Rule{Window: 7 * time.Second, Max: 7}
	custom := map[string]CustomRule{
		"/sign-in/email":     {Window: time.Minute, Max: 9},
		"/sign-in/*":         {Window: time.Minute, Max: 1},
		"/open/**":           {Disabled: true},
		"/admin/*/ban":       {Window: 5 * time.Second, Max: 2},
		"/off":               {Disabled: true},
		"/two-factor/**":     {Window: time.Second, Max: 4},
		"/two-factor/verify": {Disabled: true},
		"/zero":              {}, // neither disabled nor a valid rule: keeps the lower-precedence rule
	}
	tests := []struct {
		name        string
		path        string
		route       *Rule
		custom      map[string]CustomRule
		want        Rule
		wantLimited bool
	}{
		{"global default", "/get-session", nil, nil, Rule{10 * time.Second, 100}, true},
		{"sign-in special", "/sign-in/email", nil, nil, Rule{10 * time.Second, 3}, true},
		{"sign-up special", "/sign-up/email", nil, nil, Rule{10 * time.Second, 3}, true},
		{"change-password special", "/change-password", nil, nil, Rule{10 * time.Second, 3}, true},
		{"change-email special", "/change-email", nil, nil, Rule{10 * time.Second, 3}, true},
		{"request-password-reset special", "/request-password-reset", nil, nil, Rule{time.Minute, 3}, true},
		{"send-verification-email special", "/send-verification-email", nil, nil, Rule{time.Minute, 3}, true},
		{"forget-password special", "/forget-password/email-otp", nil, nil, Rule{time.Minute, 3}, true},
		{"email-otp send-verification-otp", "/email-otp/send-verification-otp", nil, nil, Rule{time.Minute, 3}, true},
		{"email-otp request-password-reset", "/email-otp/request-password-reset", nil, nil, Rule{time.Minute, 3}, true},
		{"email-otp check is not special", "/email-otp/check-verification-otp", nil, nil, Rule{10 * time.Second, 100}, true},
		{"route rule beats special", "/sign-in/email", routeRule, nil, *routeRule, true},
		{"route rule beats global", "/foo", routeRule, nil, *routeRule, true},
		{"invalid route rule ignored", "/foo", &Rule{}, nil, Rule{10 * time.Second, 100}, true},
		{"custom exact beats special", "/sign-in/email", nil, custom, Rule{time.Minute, 9}, true},
		{"custom exact beats route rule", "/sign-in/email", routeRule, custom, Rule{time.Minute, 9}, true},
		{"custom wildcard one segment", "/sign-in/username", nil, custom, Rule{time.Minute, 1}, true},
		{"wildcard * does not cross segments", "/sign-in/a/b", nil, custom, Rule{10 * time.Second, 3}, true},
		{"double star crosses segments (disabled)", "/open/a/b/c", nil, custom, Rule{}, false},
		{"middle wildcard", "/admin/42/ban", nil, custom, Rule{5 * time.Second, 2}, true},
		{"middle wildcard misses other tail", "/admin/42/unban", nil, custom, Rule{10 * time.Second, 100}, true},
		{"disabled exact", "/off", routeRule, custom, Rule{}, false},
		{"exact beats wildcard (disabled exact)", "/two-factor/verify", nil, custom, Rule{}, false},
		{"wildcard applies when no exact", "/two-factor/enable", nil, custom, Rule{time.Second, 4}, true},
		{"custom with no rule keeps previous", "/zero", routeRule, custom, *routeRule, true},
		{"regex metachars are literal", "/a.b", nil, map[string]CustomRule{"/a.b": {Window: time.Second, Max: 1}}, Rule{time.Second, 1}, true},
		{"dot in pattern does not match any char", "/aXb", nil, map[string]CustomRule{"/a.b*": {Window: time.Second, Max: 1}}, Rule{10 * time.Second, 100}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, limited := NewResolver(0, 0, tc.custom).Resolve(tc.path, tc.route)
			if limited != tc.wantLimited || (limited && got != tc.want) {
				t.Fatalf("Resolve(%q) = %+v, %v; want %+v, %v", tc.path, got, limited, tc.want, tc.wantLimited)
			}
		})
	}
}

func TestNewResolver_globalOverride(t *testing.T) {
	// Step 1: a configured global rule replaces the defaults
	r := NewResolver(time.Minute, 5, nil)
	got, ok := r.Resolve("/anything", nil)
	if !ok || got != (Rule{time.Minute, 5}) {
		t.Fatalf("global = %+v, %v", got, ok)
	}
	// Step 2: special rules still win over the configured global rule
	got, _ = r.Resolve("/sign-in/email", nil)
	if got != (Rule{10 * time.Second, 3}) {
		t.Fatalf("special = %+v", got)
	}
}

func TestNewResolver_wildcardPrecedenceIsDeterministic(t *testing.T) {
	// longer (more specific) wildcard patterns win, regardless of map order
	custom := map[string]CustomRule{
		"/a/**":  {Window: time.Second, Max: 1},
		"/a/b/*": {Window: time.Second, Max: 2},
	}
	for i := 0; i < 50; i++ {
		got, _ := NewResolver(0, 0, custom).Resolve("/a/b/c", nil)
		if got.Max != 2 {
			t.Fatalf("iteration %d: Max = %d, want 2", i, got.Max)
		}
	}
}
