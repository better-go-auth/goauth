package autherr

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

// TestIsNotFound checks the shared status-based not-found check (C5): only a 404 *AuthError, possibly
// wrapped, counts; message text never does.
func TestIsNotFound(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"404 AuthError", NotFoundErr("user not found"), true},
		{"wrapped 404", fmt.Errorf("repo: %w", NotFoundErr("x")), true},
		{"double wrapped 404", fmt.Errorf("svc: %w", fmt.Errorf("repo: %w", NotFoundErr("x"))), true},
		{"joined 404", errors.Join(errors.New("other"), NotFoundErr("x")), true},
		{"plain error saying not found", errors.New("record not found"), false},
		{"driver error saying not found", fmt.Errorf("pq: relation \"user\" not found"), false},
		{"500 AuthError saying not found", New("INTERNAL_SERVER_ERROR", "table not found", http.StatusInternalServerError), false},
		{"400 AuthError", New(RecordNotFound, "bad", http.StatusBadRequest), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsNotFound(tc.err); got != tc.want {
				t.Fatalf("IsNotFound(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
