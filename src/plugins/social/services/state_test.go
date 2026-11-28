package services

// Regression tests for finding N1 (fix plan item 1.1): client additionalData must never set a reserved
// OAuth state key. Before the fix, marshal copied additionalData first and overlaid only the fields that
// json.Marshal(StateData) emitted, so omitempty-empty fields (link, errorURL, newUserURL, requestSignUp)
// kept the client's value, and parseStateData decoded them into the typed fields.

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"
)

// signInState is the state SignInSocial builds for a plain sign-in (no link, no error/new-user URL).
// stateExpiresAt is fixed once, so two signInState calls (want / got) never straddle a millisecond boundary.
var stateExpiresAt = time.Now().Add(stateTTL).UnixMilli()

func signInState(additional map[string]any) *StateData {
	return &StateData{
		CallbackURL:    "/dashboard",
		CodeVerifier:   "server-verifier",
		ExpiresAt:      stateExpiresAt,
		OAuthState:     "server-state",
		AdditionalData: additional,
	}
}

// roundTrip marshals d and parses the payload back, failing the test on any error.
func roundTrip(t *testing.T, d *StateData) (*StateData, map[string]any) {
	t.Helper()
	// Step 1: encode the state like generateState does
	payload, err := d.marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Step 2: decode the raw JSON object (what better-auth would read)
	var raw map[string]any
	if err := json.Unmarshal([]byte(payload), &raw); err != nil {
		t.Fatalf("payload is not a JSON object: %v (%s)", err, payload)
	}
	// Step 3: parse it like parseState does
	parsed, err := parseStateData(payload)
	if err != nil {
		t.Fatalf("parseStateData: %v (%s)", err, payload)
	}
	return parsed, raw
}

// hostileValues are the values an attacker may put under a reserved key (every JSON type).
var hostileValues = map[string]any{
	"object":       map[string]any{"userId": "victim-user-id", "email": "attacker@example.com"},
	"string":       "https://evil.example/steal",
	"number":       float64(9999999999999),
	"negative":     float64(-1),
	"array":        []any{"a", map[string]any{"userId": "victim-user-id"}},
	"bool-true":    true,
	"bool-false":   false,
	"null":         nil,
	"empty-object": map[string]any{},
	"empty-string": "",
}

// TestStateMarshal_ReservedKeysFromAdditionalDataAreIgnored injects every reserved key with every JSON type
// into a sign-in's additionalData: the state must carry only the server's values.
func TestStateMarshal_ReservedKeysFromAdditionalDataAreIgnored(t *testing.T) {
	keys := make([]string, 0, len(stateKeys))
	for k := range stateKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) != 8 {
		t.Fatalf("stateKeys changed (%v): extend this test", keys)
	}
	for _, key := range keys {
		for name, value := range hostileValues {
			t.Run(key+"/"+name, func(t *testing.T) {
				want := signInState(nil)
				got, raw := roundTrip(t, signInState(map[string]any{key: value, "keep": "me"}))

				// the typed fields are exactly the server's
				if got.Link != nil {
					t.Fatalf("Link = %+v, want nil for a sign-in", got.Link)
				}
				if got.ErrorURL != "" || got.NewUserURL != "" || got.RequestSignUp != nil {
					t.Fatalf("errorURL=%q newUserURL=%q requestSignUp=%v, want all empty", got.ErrorURL, got.NewUserURL, got.RequestSignUp)
				}
				if got.CallbackURL != want.CallbackURL || got.CodeVerifier != want.CodeVerifier ||
					got.ExpiresAt != want.ExpiresAt || got.OAuthState != want.OAuthState {
					t.Fatalf("server field overwritten: %+v", got)
				}
				// the omitempty keys the server left empty are absent from the payload
				for _, k := range []string{"link", "errorURL", "newUserURL", "requestSignUp"} {
					if _, ok := raw[k]; ok {
						t.Fatalf("payload carries client %q: %v", k, raw)
					}
				}
				// the reserved key never shows up as additional data either, other keys survive
				if _, ok := got.AdditionalData[key]; ok {
					t.Fatalf("reserved %q kept in AdditionalData", key)
				}
				if got.AdditionalData["keep"] != "me" {
					t.Fatalf("legit additional data lost: %v", got.AdditionalData)
				}
			})
		}
	}
}

// TestStateMarshal_LinkFlowKeepsServerLink: on /link-social the server link wins over a forged one.
func TestStateMarshal_LinkFlowKeepsServerLink(t *testing.T) {
	d := signInState(map[string]any{"link": map[string]any{"userId": "victim", "email": "victim@example.com"}})
	d.Link = &StateLink{UserID: "me", Email: "me@example.com"}
	got, raw := roundTrip(t, d)
	if got.Link == nil || got.Link.UserID != "me" || got.Link.Email != "me@example.com" {
		t.Fatalf("Link = %+v, want the server's", got.Link)
	}
	if !reflect.DeepEqual(raw["link"], map[string]any{"userId": "me", "email": "me@example.com"}) {
		t.Fatalf("payload link = %v", raw["link"])
	}
}

// TestStateMarshal_ServerURLsWinOverAdditionalData: server-set errorURL / newUserURL / requestSignUp win.
func TestStateMarshal_ServerURLsWinOverAdditionalData(t *testing.T) {
	d := signInState(map[string]any{"errorURL": "https://evil.example/e", "newUserURL": "https://evil.example/n", "requestSignUp": false})
	d.ErrorURL, d.NewUserURL = "/error", "/welcome"
	yes := true
	d.RequestSignUp = &yes
	got, _ := roundTrip(t, d)
	if got.ErrorURL != "/error" || got.NewUserURL != "/welcome" || got.RequestSignUp == nil || !*got.RequestSignUp {
		t.Fatalf("server fields lost: %+v", got)
	}
}

// TestStateParse_CaseVariantKeysDoNotFillTypedFields: encoding/json matches keys case-insensitively, so a
// non-reserved key such as "LINK" or "ErrorURL" must not fill the typed field (it stays additional data).
func TestStateParse_CaseVariantKeysDoNotFillTypedFields(t *testing.T) {
	add := map[string]any{
		"LINK":          map[string]any{"userId": "victim", "email": "a@example.com"},
		"Link":          map[string]any{"userId": "victim", "email": "a@example.com"},
		"ErrorURL":      "https://evil.example/e",
		"NEWUSERURL":    "https://evil.example/n",
		"RequestSignUp": true,
		"CallbackUrl":   "https://evil.example/cb",
	}
	got, _ := roundTrip(t, signInState(add))
	if got.Link != nil || got.ErrorURL != "" || got.NewUserURL != "" || got.RequestSignUp != nil {
		t.Fatalf("case-variant key filled a typed field: %+v", got)
	}
	if got.CallbackURL != "/dashboard" {
		t.Fatalf("CallbackURL = %q", got.CallbackURL)
	}
	for k := range add {
		if _, ok := got.AdditionalData[k]; !ok {
			t.Fatalf("additional key %q lost: %v", k, got.AdditionalData)
		}
	}
}

// TestStateMarshal_LegitAdditionalDataRoundTrips: nested non-reserved data is preserved as-is.
func TestStateMarshal_LegitAdditionalDataRoundTrips(t *testing.T) {
	add := map[string]any{
		"plan":     "pro",
		"count":    float64(3),
		"nested":   map[string]any{"link": "not-reserved-here", "list": []any{float64(1), "two", nil}},
		"flag":     true,
		"nothing":  nil,
		"unicode":  "héllo ✓",
		"linkText": "x",
	}
	got, _ := roundTrip(t, signInState(add))
	if !reflect.DeepEqual(got.AdditionalData, add) {
		t.Fatalf("AdditionalData = %#v, want %#v", got.AdditionalData, add)
	}
}

// TestStateMarshal_LegitPayloadShape keeps the better-auth wire format: the exact key set of a legit state.
func TestStateMarshal_LegitPayloadShape(t *testing.T) {
	t.Run("sign-in", func(t *testing.T) {
		_, raw := roundTrip(t, signInState(map[string]any{"foo": "bar"}))
		assertKeys(t, raw, "callbackURL", "codeVerifier", "expiresAt", "oauthState", "foo")
	})
	t.Run("link with every field", func(t *testing.T) {
		d := signInState(nil)
		d.ErrorURL, d.NewUserURL = "/e", "/n"
		d.Link = &StateLink{UserID: "u", Email: "e@example.com"}
		yes := true
		d.RequestSignUp = &yes
		_, raw := roundTrip(t, d)
		assertKeys(t, raw, "callbackURL", "codeVerifier", "errorURL", "newUserURL", "link", "expiresAt", "requestSignUp", "oauthState")
	})
}

func assertKeys(t *testing.T, raw map[string]any, want ...string) {
	t.Helper()
	got := make([]string, 0, len(raw))
	for k := range raw {
		got = append(got, k)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("payload keys = %v, want %v", got, want)
	}
}

// TestParseStateData_Validation covers the schema checks on stored payloads (odd types fail closed).
func TestParseStateData_Validation(t *testing.T) {
	const base = `"callbackURL":"/","codeVerifier":"v","expiresAt":1`
	for name, tc := range map[string]struct {
		payload string
		ok      bool
	}{
		"minimal":                {`{` + base + `}`, true},
		"server link":            {`{` + base + `,"link":{"userId":"u","email":"e"}}`, true},
		"link null":              {`{` + base + `,"link":null}`, true},
		"link as string":         {`{` + base + `,"link":"victim"}`, false},
		"link as number":         {`{` + base + `,"link":42}`, false},
		"link as array":          {`{` + base + `,"link":[{"userId":"u"}]}`, false},
		"link without userId":    {`{` + base + `,"link":{"email":"e"}}`, false},
		"errorURL as object":     {`{` + base + `,"errorURL":{"x":1}}`, false},
		"requestSignUp string":   {`{` + base + `,"requestSignUp":"yes"}`, false},
		"missing callbackURL":    {`{"codeVerifier":"v","expiresAt":1}`, false},
		"callbackURL null":       {`{"callbackURL":null,"codeVerifier":"v","expiresAt":1}`, false},
		"callbackURL number":     {`{"callbackURL":1,"codeVerifier":"v","expiresAt":1}`, false},
		"missing codeVerifier":   {`{"callbackURL":"/","expiresAt":1}`, false},
		"missing expiresAt":      {`{"callbackURL":"/","codeVerifier":"v"}`, false},
		"expiresAt string":       {`{"callbackURL":"/","codeVerifier":"v","expiresAt":"1"}`, false},
		"not an object":          {`[1,2]`, false},
		"null payload":           {`null`, false},
		"case variant typed key": {`{` + base + `,"Link":{"userId":"victim"}}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := parseStateData(tc.payload)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if err == nil && name == "case variant typed key" && d.Link != nil {
				t.Fatalf("Link filled from %q: %+v", "Link", d.Link)
			}
		})
	}
}
