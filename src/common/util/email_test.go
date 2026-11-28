package util_test

import (
	"testing"

	"github.com/better-go-auth/goauth/src/common/util"
)

// TestValidEmail checks the shared bare-address rule used by core sign-up, access-token and email-OTP.
func TestValidEmail(t *testing.T) {
	cases := map[string]bool{
		"a@b.co":             true,
		"user.name+tag@x.io": true,
		"":                   false,
		"not-an-email":       false,
		"Bob <a@b.co>":       false,
		"<a@b.co>":           false,
		" a@b.co":            false,
		"a@b.co ":            false,
	}
	for in, want := range cases {
		if got := util.ValidEmail(in); got != want {
			t.Errorf("ValidEmail(%q) = %v, want %v", in, got, want)
		}
	}
}
