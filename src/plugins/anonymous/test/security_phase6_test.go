package test

// Phase 6.6 regression test (N19): anonymous e-mail addresses are random whatever ID format is configured.

import (
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/plugins/anonymous"
	anonconfig "github.com/better-go-auth/goauth/src/plugins/anonymous/config"
	compattest "github.com/better-go-auth/goauth/src/tests/compat"
)

// TestAnonymousEmail_NotDerivedFromIDFormat: with a sequential ID generator (the worst case of a guessable
// IDFormat) the generated address still carries 32 random [a-zA-Z0-9] characters, and two addresses differ.
func TestAnonymousEmail_NotDerivedFromIDFormat(t *testing.T) {
	cases := []struct {
		name   string
		domain string
		re     *regexp.Regexp
	}{
		{"default domain", "", regexp.MustCompile(`^temp@[A-Za-z0-9]{32}\.com$`)},
		{"custom domain", "example.org", regexp.MustCompile(`^temp-[A-Za-z0-9]{32}@example\.org$`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seq atomic.Int64
			s := compattest.NewServer(t,
				compattest.WithPlugin(anonymous.New(anonconfig.AnonymousConfig{EmailDomainName: tc.domain})),
				compattest.WithConfig(func(c *config.AuthConfig) {
					c.BaseURL = "http://localhost:3000"
					c.TrustedOrigins = append(c.TrustedOrigins, "http://127.0.0.1:*", "http://localhost:*")
					c.Advanced.Database.GenerateID = func() string { return "id" + strconv.FormatInt(seq.Add(1), 10) }
				}),
			)
			s.Client.Jar = nil
			h := &harness{Server: s}
			a, _ := h.signInAnonymous(t)
			b, _ := h.signInAnonymous(t)
			for _, u := range []userBody{a.User, b.User} {
				if !tc.re.MatchString(u.Email) {
					t.Fatalf("anonymous email %q is not a 32-char random address", u.Email)
				}
			}
			if a.User.Email == b.User.Email {
				t.Fatalf("two anonymous users got the same address %q", a.User.Email)
			}
		})
	}
}
