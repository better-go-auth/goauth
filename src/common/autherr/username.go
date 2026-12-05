package autherr

import (
	"errors"
	"net/http"
)

// ErrUsernameTaken is USERNAME_IS_ALREADY_TAKEN (same code, message and status as the username plugin's own
// check). Repositories return it, wrapped, when the unique username index rejects an insert or update that
// raced past the availability check; callers pass it through instead of answering a 500.
var ErrUsernameTaken = New("USERNAME_IS_ALREADY_TAKEN", "Username is already taken. Please try another.", http.StatusBadRequest)

// UsernameTakenOr returns ErrUsernameTaken when err wraps it and fallback otherwise.
func UsernameTakenOr(err error, fallback *AuthError) error {
	if errors.Is(err, ErrUsernameTaken) {
		return ErrUsernameTaken
	}
	return fallback
}
