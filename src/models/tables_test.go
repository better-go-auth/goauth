package models

import (
	"testing"

	"github.com/better-go-auth/goauth/src/common/naming"
	"gorm.io/gorm/schema"
)

// TestTableName_FollowsNamer checks the TableName(namer) methods: defaults, a goauth Namer with prefix and
// overrides, and two namers in one process.
func TestTableName_FollowsNamer(t *testing.T) {
	// Step 1: a plain namer falls back to better-auth's names
	plain := schema.NamingStrategy{}
	if got := (User{}).TableName(plain); got != "user" {
		t.Errorf("default user table: got %q, want %q", got, "user")
	}
	if got := (Verification{}).TableName(plain); got != "verification" {
		t.Errorf("default verification table: got %q", got)
	}

	// Step 2: a goauth Namer with a prefix and an override
	custom := naming.Wrap(nil, naming.Config{TablePrefix: "auth_", TableNames: map[string]string{ModelUser: "app_users"}})
	if got := (User{}).TableName(custom); got != "auth_app_users" {
		t.Errorf("custom user table: got %q, want %q", got, "auth_app_users")
	}
	if got := (Session{}).TableName(custom); got != "auth_session" {
		t.Errorf("custom session table: got %q, want %q", got, "auth_session")
	}

	// Step 3: the GORM preset follows the host namer
	gormNamer := naming.Wrap(schema.NamingStrategy{}, naming.Config{Preset: naming.PresetGORM})
	if got := (Account{}).TableName(gormNamer); got != "accounts" {
		t.Errorf("gorm account table: got %q, want %q", got, "accounts")
	}

	// Step 4: another configuration in the same process is not affected
	if got := (User{}).TableName(custom); got != "auth_app_users" {
		t.Errorf("custom user table after other namers: got %q", got)
	}
}

func TestCoreModels(t *testing.T) {
	if got := len(CoreModels()); got != 4 {
		t.Fatalf("CoreModels = %d models, want 4", got)
	}
}
