// Package models is goauth's stable public model package: type aliases of the GORM models goauth owns, for
// host applications that relate their own tables to them:
//
//	type Course struct {
//		ID      string
//		OwnerID string
//		Owner   models.User `gorm:"foreignKey:OwnerID"`
//	}
//
// The aliases are the real types, so Preload, Joins and foreign keys work on the same *gorm.DB. Table and column
// names follow the naming configuration (see gormstore.Namer and the GoAuth.Naming option); call SetupGoAuth (or
// gormstore.Namer) before the host parses these models on a database.
//
// Prefer reading goauth's rows through GORM and writing them through goauth's API, so hooks, the session
// cache and session revocation run.
package models

import (
	coremodels "github.com/better-go-auth/goauth/src/models"
	jwtmodels "github.com/better-go-auth/goauth/src/plugins/jwt/models"
	orgmodels "github.com/better-go-auth/goauth/src/plugins/org/models"
	passkeymodels "github.com/better-go-auth/goauth/src/plugins/passkey/models"
	twofactormodels "github.com/better-go-auth/goauth/src/plugins/two-factor/models"
)

// Core models.
type (
	// User is better-auth's `user` model plus goauth extras.
	User = coremodels.User
	// Session is better-auth's `session` model plus goauth extras.
	Session = coremodels.Session
	// Account is better-auth's `account` model.
	Account = coremodels.Account
	// Verification is better-auth's `verification` model.
	Verification = coremodels.Verification
)

// Organization plugin models.
type (
	Organization     = orgmodels.Organization
	Member           = orgmodels.Member
	Invitation       = orgmodels.Invitation
	Team             = orgmodels.Team
	TeamMember       = orgmodels.TeamMember
	OrganizationRole = orgmodels.OrganizationRole
)

// JWK is the JWT plugin's `jwks` model.
type JWK = jwtmodels.JWK

// TwoFactor is the two-factor plugin's `twoFactor` model.
type TwoFactor = twofactormodels.TwoFactor

// Passkey is the passkey plugin's `passkey` model.
type Passkey = passkeymodels.Passkey
