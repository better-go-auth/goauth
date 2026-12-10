// Package clientip resolves the client IP of a request behind zero or more proxies, following
// better-auth's getIP: configured headers in order (default x-forwarded-for), a forwarded list read from
// the right past trusted proxies, and only a single-address header when no proxies are trusted.
//
// Unlike better-auth (which cannot see the socket), the connection address is used as well: forwarded
// headers are ignored when TrustedProxies is set and the connection does not come from one of them, and the
// connection address is the fallback when no header yields an address.
package clientip

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// DefaultHeaders are checked when Options.Headers is empty.
var DefaultHeaders = []string{"x-forwarded-for"}

// Options configure Resolve.
type Options struct {
	Headers        []string
	TrustedProxies []netip.Prefix
	// IPv6Subnet is the prefix length RateLimitKey groups IPv6 addresses by (0: 64).
	IPv6Subnet int
}

// ParsePrefix parses a trusted proxy entry: an IP ("10.0.0.1") or a CIDR range ("10.0.0.0/8").
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		// an IPv4-mapped range is compared against unmapped addresses
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q: %w", s, err)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ParsePrefixes parses a trusted proxy list, skipping invalid entries (config validation reports them).
func ParsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Resolve returns the client IP of req ("" when none can be determined).
func Resolve(req *http.Request, o Options) string {
	if req == nil {
		return ""
	}
	// Step 1: the connection address (the direct peer: the client or the nearest proxy)
	peer, hasPeer := parseAddr(hostOf(req.RemoteAddr))
	// Step 2: with trusted proxies, forwarded headers count only when the peer is one of them
	useHeaders := true
	if len(o.TrustedProxies) > 0 && hasPeer && !trusted(peer, o.TrustedProxies) {
		useHeaders = false
	}
	// Step 3: the configured headers, in order
	if useHeaders {
		headers := o.Headers
		if len(headers) == 0 {
			headers = DefaultHeaders
		}
		for _, name := range headers {
			v := req.Header.Get(name)
			if v == "" {
				continue
			}
			if ip, ok := fromHeader(v, o.TrustedProxies); ok {
				return ip.String()
			}
		}
	}
	// Step 4: fall back to the connection address
	if hasPeer {
		return peer.String()
	}
	return ""
}

// fromHeader picks the client from a header value. With trusted proxies the list is walked from the right,
// skipping trusted hops; the first untrusted address is the client (an unparsable hop ends the walk).
// Without them, only a single-address value is trusted: the leftmost entry of a list is client-supplied.
func fromHeader(v string, proxies []netip.Prefix) (netip.Addr, bool) {
	// Step 1: split the forwarded list
	var hops []string
	for _, h := range strings.Split(v, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hops = append(hops, h)
		}
	}
	if len(hops) == 0 {
		return netip.Addr{}, false
	}
	// Step 2: trusted proxies: right to left past the proxies
	if len(proxies) > 0 {
		for i := len(hops) - 1; i >= 0; i-- {
			a, ok := parseAddr(hops[i])
			if !ok {
				return netip.Addr{}, false
			}
			if trusted(a, proxies) {
				continue
			}
			return a, true
		}
		return netip.Addr{}, false
	}
	// Step 3: no trusted proxies: a single address only
	if len(hops) != 1 {
		return netip.Addr{}, false
	}
	return parseAddr(hops[0])
}

// RateLimitKey returns the address used in rate limit keys: IPv6 addresses are grouped by subnet (default
// /64, better-auth's ipv6Subnet) so one host cannot rotate through its prefix to reset its limit.
func RateLimitKey(ip string, ipv6Subnet int) string {
	a, ok := parseAddr(ip)
	if !ok {
		return ip
	}
	if a.Is4() {
		return a.String()
	}
	if ipv6Subnet <= 0 || ipv6Subnet > 128 {
		ipv6Subnet = 64
	}
	p, err := a.Prefix(ipv6Subnet)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// parseAddr parses an IP (optionally with a zone or IPv4-mapped) into its plain form.
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	// a forwarded hop may carry a port ("1.2.3.4:5678", "[::1]:80")
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func hostOf(remoteAddr string) string {
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return h
	}
	return remoteAddr
}

func trusted(a netip.Addr, proxies []netip.Prefix) bool {
	for _, p := range proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
