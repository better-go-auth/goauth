package gormutil

import (
	"errors"
	"testing"

	"github.com/better-go-auth/goauth/src/models"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestIsUniqueViolationOn feeds the SQLite, Postgres and MySQL driver messages (and GORM's translated error)
// to the detector; only the username index counts, and a rejected value containing "username" does not.
func TestIsUniqueViolationOn(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", errors.New("connection refused"), false},
		{"sqlite username", errors.New("UNIQUE constraint failed: users.username"), true},
		{"sqlite email", errors.New("UNIQUE constraint failed: users.email"), false},
		{"sqlite several columns", errors.New("UNIQUE constraint failed: users.email, users.username"), true},
		{"postgres username", errors.New(`ERROR: duplicate key value violates unique constraint "idx_users_username" (SQLSTATE 23505)`), true},
		{"postgres email", errors.New(`ERROR: duplicate key value violates unique constraint "idx_users_email" (SQLSTATE 23505)`), false},
		{"mysql 8 username", errors.New("Error 1062 (23000): Duplicate entry 'bob' for key 'users.idx_users_username'"), true},
		{"mysql 5 username", errors.New("Error 1062: Duplicate entry 'bob' for key 'idx_users_username'"), true},
		{"mysql email with username-like value", errors.New("Error 1062 (23000): Duplicate entry 'username@x.com' for key 'users.idx_users_email'"), false},
		{"mysql value containing the key text", errors.New("Duplicate entry 'a' for key 'users.idx_users_username' for key 'users.idx_users_email'"), false},
		{"translated by gorm", gorm.ErrDuplicatedKey, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsUniqueViolationOn(db, &models.User{}, "Username", tc.err); got != tc.want {
				t.Fatalf("IsUniqueViolationOn(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
