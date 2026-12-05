package cookies

import "strings"

// ReplaceInHeader returns the Cookie request header with every cookie named in drop removed and injected
// (a "name=value" pair) added. The bearer and access-token plugins use it to make a valid credential in the
// Authorization header replace whatever session cookie the request already carries (expired, revoked or
// another user's), so a stale cookie cannot outvote the token. Other cookies are kept in order.
func ReplaceInHeader(existing string, drop []string, injected string) string {
	kept := make([]string, 0, 4)
	for _, part := range strings.Split(existing, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name := part
		if i := strings.Index(part, "="); i >= 0 {
			name = part[:i]
		}
		dropped := false
		for _, d := range drop {
			if d != "" && strings.TrimSpace(name) == d {
				dropped = true
				break
			}
		}
		if !dropped {
			kept = append(kept, part)
		}
	}
	if injected == "" {
		return strings.Join(kept, "; ")
	}
	return strings.Join(append(kept, injected), "; ")
}
