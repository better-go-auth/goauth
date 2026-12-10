package models

import (
	"github.com/better-go-auth/goauth/src/common/naming"
	"gorm.io/gorm/schema"
)

// better-auth model names. They key the table and column configuration (GoAuthConfig.TableNames / Columns)
// and, under the default preset, are the table names themselves.
const (
	ModelUser             = "user"
	ModelSession          = "session"
	ModelAccount          = "account"
	ModelVerification     = "verification"
	//org plugins
	ModelOrganization     = "organization"
	ModelMember           = "member"
	ModelInvitation       = "invitation"
	ModelTeam             = "team"
	ModelTeamMember       = "teamMember"
	ModelOrganizationRole = "organizationRole"
	//jwk plugins
	ModelJWKS             = "jwks"
	//twofactor plugins
	ModelTwoFactor        = "twoFactor"
	//passkey
	ModelPasskey          = "passkey"
)

func init() {
	naming.Register(ModelUser, &User{})
	naming.Register(ModelSession, &Session{})
	naming.Register(ModelAccount, &Account{})
	naming.Register(ModelVerification, &Verification{})
}

// CoreModels returns pointers to goauth's core GORM models (the tables every installation needs), parents
// before children.
func CoreModels() []any {
	return []any{&User{}, &Session{}, &Account{}, &Verification{}}
}

// TableName implements schema.TablerWithNamer: the table follows the namer of the database the model is
// parsed on (see the naming package), so a host struct that is also called User never collides with it.
func (User) TableName(namer schema.Namer) string { return naming.TableFor(namer, ModelUser) }

// TableName implements schema.TablerWithNamer.
func (Session) TableName(namer schema.Namer) string { return naming.TableFor(namer, ModelSession) }

// TableName implements schema.TablerWithNamer.
func (Account) TableName(namer schema.Namer) string { return naming.TableFor(namer, ModelAccount) }

// TableName implements schema.TablerWithNamer.
func (Verification) TableName(namer schema.Namer) string {
	return naming.TableFor(namer, ModelVerification)
}
