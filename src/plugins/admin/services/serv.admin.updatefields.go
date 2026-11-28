package services

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
)

// userFieldKind is the JSON value shape an update-user key accepts.
type userFieldKind int

const (
	kindString     userFieldKind = iota // non-null string
	kindNullString                      // string or null (stored as NULL when empty or null)
	kindBool                            // boolean
	kindNullTime                        // RFC 3339 string, epoch milliseconds or null
	kindRole                            // role string or array of role strings (comma form)
)

// userField maps one better-auth JSON key to the Go field of models.User that GORM updates.
type userField struct {
	field string
	kind  userFieldKind
}

// updatableUserFields is the explicit allowlist of keys admin update-user accepts (better-auth camelCase
// JSON names only). Anything else (PascalCase Go names, snake_case columns, id, createdAt, deletedAt,
// password, twoFactorEnabled, isAnonymous, lastLogin*...) is rejected with 400 before it can reach the
// database. The handler gates role, banned/banReason/banExpires and email/emailVerified/phoneNumberVerified
// behind their own permissions (user:set-role, user:ban, user:set-email).
var updatableUserFields = map[string]userField{
	"name":                {"Name", kindString},
	"image":               {"Image", kindNullString},
	"firstName":           {"FirstName", kindString},
	"lastName":            {"LastName", kindString},
	"displayName":         {"DisplayName", kindNullString},
	"bio":                 {"Bio", kindNullString},
	"gender":              {"Gender", kindNullString},
	"timezone":            {"Timezone", kindNullString},
	"locale":              {"Locale", kindString},
	"dateOfBirth":         {"DateOfBirth", kindNullTime},
	"username":            {"Username", kindNullString},
	"displayUsername":     {"DisplayUsername", kindNullString},
	"phoneNumber":         {"PhoneNumber", kindNullString},
	"phoneNumberVerified": {"PhoneNumberVerified", kindBool},
	"email":               {"Email", kindString},
	"emailVerified":       {"EmailVerified", kindBool},
	"role":                {"Role", kindRole},
	"banned":              {"Banned", kindBool},
	"banReason":           {"BanReason", kindNullString},
	"banExpires":          {"BanExpires", kindNullTime},
}

// UpdatableUserFieldKey reports whether key is an accepted update-user key.
func UpdatableUserFieldKey(key string) bool {
	_, ok := updatableUserFields[key]
	return ok
}

func badField(key, why string) error {
	return autherr.New(autherr.BadRequest, fmt.Sprintf("invalid value for %q: %s", key, why), http.StatusBadRequest)
}

// buildUserUpdates validates data against the allowlist and returns the GORM update map (Go field name ->
// typed value).
func buildUserUpdates(data map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(data))
	for key, raw := range data {
		// Step 1: the key must be an allowlisted better-auth name, spelled exactly
		f, ok := updatableUserFields[key]
		if !ok {
			return nil, autherr.New(autherr.BadRequest, fmt.Sprintf("field %q cannot be updated via update-user", key), http.StatusBadRequest)
		}
		// Step 2: coerce the JSON value to the model's type
		switch f.kind {
		case kindString:
			s, ok := raw.(string)
			if !ok {
				return nil, badField(key, "expected a string")
			}
			s = strings.TrimSpace(s)
			if key == "email" {
				s = strings.ToLower(s)
				if !emailRegex.MatchString(s) {
					return nil, badField(key, "invalid email")
				}
			}
			if key == "name" && s == "" {
				return nil, badField(key, "must not be empty")
			}
			out[f.field] = s
		case kindNullString:
			if raw == nil {
				out[f.field] = nil
				break
			}
			s, ok := raw.(string)
			if !ok {
				return nil, badField(key, "expected a string or null")
			}
			// unique nullable columns (username, phoneNumber) must stay NULL rather than ""
			if s == "" && (key == "username" || key == "phoneNumber") {
				out[f.field] = nil
				break
			}
			out[f.field] = s
		case kindBool:
			b, ok := raw.(bool)
			if !ok {
				return nil, badField(key, "expected a boolean")
			}
			out[f.field] = b
		case kindNullTime:
			if raw == nil {
				out[f.field] = nil
				break
			}
			switch v := raw.(type) {
			case string:
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					return nil, badField(key, "expected an RFC 3339 date")
				}
				out[f.field] = t.UTC()
			case float64:
				out[f.field] = time.UnixMilli(int64(v)).UTC()
			default:
				return nil, badField(key, "expected a date or null")
			}
		case kindRole:
			role := roleFromValue(raw)
			if role == "" {
				return nil, badField(key, "expected a role string or array of role strings")
			}
			out[f.field] = role
		}
	}
	return out, nil
}

// roleFromValue converts a role JSON value (string or array of strings) to goauth's comma form.
func roleFromValue(v any) string {
	switch r := v.(type) {
	case string:
		return r
	case []any:
		parts := make([]string, 0, len(r))
		for _, x := range r {
			s, ok := x.(string)
			if !ok {
				return ""
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ",")
	case []string:
		return strings.Join(r, ",")
	}
	return ""
}
