package services

import (
	"errors"
	"fmt"
	"testing"

	autherr "github.com/better-go-auth/goauth/src/common/autherr"
)

// TestIsNotFound_NoSubstringMatch is the C5 regression: an error that only says "not found" in its text
// must not be treated as a missing record, while a (wrapped) 404 AuthError still is.
func TestIsNotFound_NoSubstringMatch(t *testing.T) {
	if isNotFound(errors.New("smtp: mailbox not found")) {
		t.Fatal("a plain error containing \"not found\" must not count as not-found")
	}
	if !isNotFound(fmt.Errorf("repo: %w", autherr.NotFoundErr("user"))) {
		t.Fatal("a wrapped 404 AuthError must count as not-found")
	}
	type U struct{}
	if v, err := acceptNotFound[U](nil, errors.New("db: table not found")); err == nil || v != nil {
		t.Fatal("acceptNotFound must pass through a non-404 error")
	}
}
