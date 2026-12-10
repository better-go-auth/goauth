package clientip

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func mustPrefixes(t *testing.T, list ...string) Options {
	t.Helper()
	var o Options
	for _, s := range list {
		p, err := ParsePrefix(s)
		if err != nil {
			t.Fatalf("ParsePrefix(%q): %v", s, err)
		}
		o.TrustedProxies = append(o.TrustedProxies, p)
	}
	return o
}

func TestResolve(t *testing.T) {
	trusted := func(list ...string) Options { return mustPrefixes(t, list...) }
	tests := []struct {
		name       string
		remoteAddr string
		headers    map[string]string
		opts       Options
		want       string
	}{
		{"no header uses peer", "203.0.113.9:1234", nil, Options{}, "203.0.113.9"},
		{"single XFF is trusted without proxies", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "198.51.100.7"}, Options{}, "198.51.100.7"},
		{"multi-value XFF falls back to peer without proxies", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "1.2.3.4, 5.6.7.8"}, Options{}, "10.0.0.1"},
		{"spoofed leftmost is ignored", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "6.6.6.6, 198.51.100.7"}, Options{}, "10.0.0.1"},
		{"single XFF with port", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "198.51.100.7:4000"}, Options{}, "198.51.100.7"},
		{"unparsable single XFF falls back to peer", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "garbage"}, Options{}, "10.0.0.1"},
		{"IPv4-mapped XFF unmaps", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "::ffff:198.51.100.7"}, Options{}, "198.51.100.7"},
		{"IPv4-mapped peer unmaps", "[::ffff:192.0.2.1]:80", nil, Options{}, "192.0.2.1"},
		{"RemoteAddr without port", "192.0.2.5", nil, Options{}, "192.0.2.5"},
		{"empty RemoteAddr and no header", "", nil, Options{}, ""},
		{"trusted proxies: walk right to left", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "6.6.6.6, 198.51.100.7, 10.0.0.2"}, trusted("10.0.0.0/8"), "198.51.100.7"},
		{"trusted proxies: single IP entry", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "198.51.100.7"}, trusted("10.0.0.1"), "198.51.100.7"},
		{"trusted proxies: peer not trusted ignores headers", "203.0.113.9:1", map[string]string{"X-Forwarded-For": "198.51.100.7"}, trusted("10.0.0.0/8"), "203.0.113.9"},
		{"trusted proxies: all hops trusted falls back to peer", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "10.0.0.5, 10.0.0.2"}, trusted("10.0.0.0/8"), "10.0.0.1"},
		{"trusted proxies: unparsable hop ends the walk", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "1.1.1.1, nope, 10.0.0.2"}, trusted("10.0.0.0/8"), "10.0.0.1"},
		{"trusted proxies: IPv6 CIDR", "[fd00::1]:1", map[string]string{"X-Forwarded-For": "198.51.100.7, fd00::2"}, trusted("fd00::/8"), "198.51.100.7"},
		{"custom header", "10.0.0.1:1", map[string]string{"X-Real-IP": "198.51.100.7"}, Options{Headers: []string{"x-real-ip"}}, "198.51.100.7"},
		{"headers checked in order", "10.0.0.1:1", map[string]string{"X-Real-IP": "198.51.100.8", "CF-Connecting-IP": "198.51.100.9"}, Options{Headers: []string{"cf-connecting-ip", "x-real-ip"}}, "198.51.100.9"},
		{"default header ignored when custom headers set", "10.0.0.1:1", map[string]string{"X-Forwarded-For": "198.51.100.7"}, Options{Headers: []string{"x-real-ip"}}, "10.0.0.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			if got := Resolve(req, tc.opts); got != tc.want {
				t.Fatalf("Resolve = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("nil request", func(t *testing.T) {
		if got := Resolve(nil, Options{}); got != "" {
			t.Fatalf("Resolve(nil) = %q", got)
		}
	})
}

func TestParsePrefix(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"10.0.0.1", "10.0.0.1/32", false},
		{" 10.0.0.1 ", "10.0.0.1/32", false},
		{"10.1.2.3/8", "10.0.0.0/8", false},
		{"::1", "::1/128", false},
		{"fd00::/8", "fd00::/8", false},
		{"::ffff:10.0.0.1", "10.0.0.1/32", false},
		{"::ffff:10.0.0.0/104", "10.0.0.0/8", false},
		{"nope", "", true},
		{"10.0.0.0/40", "", true},
		{"", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			p, err := ParsePrefix(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && p.String() != tc.want {
				t.Fatalf("prefix = %s, want %s", p, tc.want)
			}
		})
	}
}

func TestParsePrefixes_skipsInvalid(t *testing.T) {
	got := ParsePrefixes([]string{"10.0.0.1", "bad", "192.168.0.0/16"})
	if len(got) != 2 {
		t.Fatalf("got %d prefixes, want 2: %v", len(got), got)
	}
}

func TestRateLimitKey(t *testing.T) {
	tests := []struct {
		name   string
		ip     string
		subnet int
		want   string
	}{
		{"ipv4 unchanged", "203.0.113.9", 0, "203.0.113.9"},
		{"ipv4-mapped unmapped", "::ffff:203.0.113.9", 0, "203.0.113.9"},
		{"ipv6 grouped by /64 default", "2001:db8:1:2:aaaa:bbbb:cccc:dddd", 0, "2001:db8:1:2::/64"},
		{"same /64 shares a key", "2001:db8:1:2:1::1", 0, "2001:db8:1:2::/64"},
		{"custom subnet", "2001:db8:1:2:aaaa::1", 48, "2001:db8:1::/48"},
		{"out of range subnet falls back to /64", "2001:db8:1:2:aaaa::1", 200, "2001:db8:1:2::/64"},
		{"negative subnet falls back to /64", "2001:db8:1:2:aaaa::1", -1, "2001:db8:1:2::/64"},
		{"/128 keeps the host", "2001:db8::1", 128, "2001:db8::1/128"},
		{"unparsable passthrough", "not-an-ip", 0, "not-an-ip"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := RateLimitKey(tc.ip, tc.subnet); got != tc.want {
				t.Fatalf("RateLimitKey(%q, %d) = %q, want %q", tc.ip, tc.subnet, got, tc.want)
			}
		})
	}
}
