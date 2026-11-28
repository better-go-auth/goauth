package goauth

import (
	"errors"
)

// SetDefaults sets sensible default values for unspecified options.
func (opts *GoAuthOptions) SetDefaults() {
	opts.AuthConfig.SetDefaults()
}

// Validate verifies that required options are present and valid.
func (opts *GoAuthOptions) Validate() error {
	if opts.Conn == nil && opts.Repositories == nil {
		return errors.New("goauth: either database connection (Conn) or Repositories must be provided")
	}

	if err := validateMigrationMode(opts.GoAuth.Migration); err != nil {
		return err
	}
	return opts.AuthConfig.Validate()
}
