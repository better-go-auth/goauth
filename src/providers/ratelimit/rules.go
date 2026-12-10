package ratelimit

import (
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Default global rule of better-auth's rateLimit option (window 10s, max 100).
const (
	DefaultWindow = 10 * time.Second
	DefaultMax    = 100
)

// MetadataKey is the Huma operation metadata key under which a route declares its own rule (a Rule value),
// like a better-auth plugin's rateLimit entry. pluginkit sets it from Route.RateLimit.
const MetadataKey = "goauth.rateLimit"

// CustomRule overrides the rule for the paths that match its pattern (better-auth's customRules).
type CustomRule struct {
	Window time.Duration
	Max    int
	// Disabled turns rate limiting off for the matching paths (better-auth's `false`).
	Disabled bool
}

// Resolver picks the rule for a request path (relative to BasePath), with better-auth's precedence:
// the global rule, then the built-in special rules, then the route's own rule, then CustomRules.
type Resolver struct {
	global Rule
	custom []customMatcher
}

type customMatcher struct {
	pattern string
	match   func(string) bool
	rule    CustomRule
}

// NewResolver builds a resolver from the global window/max (zero: better-auth's 10s / 100) and the
// custom rules keyed by path pattern ("*" matches within one segment, "**" across segments).
func NewResolver(window time.Duration, max int, custom map[string]CustomRule) *Resolver {
	// Step 1: the global rule with better-auth's defaults
	if window <= 0 {
		window = DefaultWindow
	}
	if max <= 0 {
		max = DefaultMax
	}
	r := &Resolver{global: Rule{Window: window, Max: max}}
	// Step 2: compile the custom rules; exact patterns are checked before wildcard ones so the result does
	// not depend on map order when both match
	var exact, wild []customMatcher
	for pattern, rule := range custom {
		if strings.Contains(pattern, "*") {
			wild = append(wild, customMatcher{pattern: pattern, match: wildcardMatcher(pattern), rule: rule})
			continue
		}
		p := pattern
		exact = append(exact, customMatcher{pattern: pattern, match: func(s string) bool { return s == p }, rule: rule})
	}
	sortMatchers(wild)
	r.custom = append(exact, wild...)
	return r
}

// Resolve returns the rule for path and whether the path is limited at all. routeRule is the rule the
// route declared (nil: none).
func (r *Resolver) Resolve(path string, routeRule *Rule) (Rule, bool) {
	// Step 1: global rule
	rule := r.global
	// Step 2: built-in special rules (sign-in, sign-up, password and verification emails)
	if sr, ok := specialRule(path); ok {
		rule = sr
	}
	// Step 3: the route's own rule (better-auth's plugin rateLimit)
	if routeRule != nil && routeRule.Valid() {
		rule = *routeRule
	}
	// Step 4: the host's custom rules win; Disabled switches limiting off for the path
	for _, m := range r.custom {
		if !m.match(path) {
			continue
		}
		if m.rule.Disabled {
			return Rule{}, false
		}
		if m.rule.Window > 0 && m.rule.Max > 0 {
			rule = Rule{Window: m.rule.Window, Max: m.rule.Max}
		}
		break
	}
	return rule, rule.Valid()
}

// specialRule is better-auth's getDefaultSpecialRules: 3 requests per 10s on the credential endpoints and
// 3 per minute on the endpoints that send email.
func specialRule(path string) (Rule, bool) {
	switch {
	case strings.HasPrefix(path, "/sign-in"), strings.HasPrefix(path, "/sign-up"),
		strings.HasPrefix(path, "/change-password"), strings.HasPrefix(path, "/change-email"):
		return Rule{Window: 10 * time.Second, Max: 3}, true
	case path == "/request-password-reset", path == "/send-verification-email",
		strings.HasPrefix(path, "/forget-password"),
		path == "/email-otp/send-verification-otp", path == "/email-otp/request-password-reset":
		return Rule{Window: time.Minute, Max: 3}, true
	}
	return Rule{}, false
}

// wildcardMatcher compiles a path pattern: "**" matches anything, "*" anything but "/".
func wildcardMatcher(pattern string) func(string) bool {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch {
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i++
		case pattern[i] == '*':
			b.WriteString("[^/]*")
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	re := regexp.MustCompile(b.String())
	return re.MatchString
}

// sortMatchers orders wildcard patterns longest first (more specific patterns win), then alphabetically.
func sortMatchers(ms []customMatcher) {
	sort.Slice(ms, func(i, j int) bool {
		if len(ms[i].pattern) != len(ms[j].pattern) {
			return len(ms[i].pattern) > len(ms[j].pattern)
		}
		return ms[i].pattern < ms[j].pattern
	})
}

// noIPWarning logs the "no client IP" warning once per process.
var noIPWarning sync.Once

// WarnNoIP logs, once, that requests without a resolvable client IP share one bucket per path.
func WarnNoIP(log func(msg string, args ...any)) {
	noIPWarning.Do(func() {
		log("goauth: rate limiting could not determine a client IP and falls back to one shared bucket per path; " +
			"forward a client IP header and set Advanced.IPAddress.Headers / TrustedProxies")
	})
}
