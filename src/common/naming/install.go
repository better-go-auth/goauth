package naming

import (
	"fmt"

	"gorm.io/gorm"
)

// Install wraps db's NamingStrategy in a goauth Namer (it never replaces the host's namer) and records the
// result as the default for models parsed without one.
//
// When the database already carries a goauth Namer with an identical configuration it is reused (calling
// SetupGoAuth twice on one *gorm.DB is fine); a different configuration is an error, because GORM caches the
// parsed schemas per database and the first configuration is already baked into them.
//
// Install must run before the host parses goauth models (db.AutoMigrate, Preload, ...) on that database:
// GORM caches a model's schema, including its table name, the first time it sees the model.
func Install(db *gorm.DB, cfg Config) (*Namer, error) {
	// Step 1: reuse or refuse an existing goauth namer
	if existing, ok := From(db.Config.NamingStrategy); ok {
		if !SameConfig(existing.cfg, cfg) {
			return nil, fmt.Errorf("goauth: this *gorm.DB is already configured with a different naming configuration " +
				"(Naming, ColumnCase, TablePrefix, TableNames, Columns); use one configuration per database")
		}
		SetDefault(existing)
		return existing, nil
	}
	// Step 2: wrap the host's namer
	n := Wrap(db.Config.NamingStrategy, cfg)
	if err := n.Validate(); err != nil {
		return nil, err
	}
	db.Config.NamingStrategy = n
	SetDefault(n)
	return n, nil
}
