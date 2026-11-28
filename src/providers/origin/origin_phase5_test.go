package origin

import (
	"testing"

	"github.com/better-go-auth/goauth/src/config"
)

// TestChecker_SchemeWildcardOnlyMatchesHTTP: a "*://host" pattern trusts http and https only; script and data
// style schemes carrying the same host never match (Phase 5.4).
func TestChecker_SchemeWildcardOnlyMatchesHTTP(t *testing.T) {
	c := New(config.AuthConfig{BaseURL: "https://app.example.com", TrustedOrigins: []string{"*://trusted.example.com", "*://*.wild.example.com"}})
	cases := []struct {
		url  string
		want bool
	}{
		{"https://trusted.example.com", true},
		{"http://trusted.example.com/path?x=1", true},
		{"HTTPS://trusted.example.com", true},
		{"javascript://trusted.example.com/%0aalert(1)", false},
		{"JavaScript://trusted.example.com/%0aalert(1)", false},
		{"data://trusted.example.com/text/html,x", false},
		{"file://trusted.example.com/etc/passwd", false},
		{"vbscript://trusted.example.com/x", false},
		{"ftp://trusted.example.com", false},
		{"javascript:alert(1)//trusted.example.com", false},
		{"https://sub.wild.example.com", true},
		{"javascript://sub.wild.example.com/%0aalert(1)", false},
		{"https://trusted.example.com.evil.com", false},
		{"https://evil.com", false},
	}
	for _, tc := range cases {
		if got := c.IsTrusted(tc.url, false); got != tc.want {
			t.Errorf("IsTrusted(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}
