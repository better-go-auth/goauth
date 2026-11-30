// Package models holds the passkey plugin's database model (better-auth's `passkey` table).
package models

import (
	"time"

	"github.com/better-go-auth/goauth/src/common/naming"
	coremodels "github.com/better-go-auth/goauth/src/models"
	"gorm.io/gorm/schema"
)

// Passkey is better-auth's `passkey` model. Its table is "passkey" under the default naming preset (see the
// naming package); JSON names match better-auth's field names. Column names come from the naming
// strategy, so no field carries a column tag.
type Passkey struct {
	ID   string  `gorm:"primaryKey;size:255" json:"id"`
	Name *string `json:"name"`
	// PublicKey is the standard base64 encoding of the COSE credential public key (as @simplewebauthn stores it).
	PublicKey string `gorm:"type:text;not null" json:"publicKey"`
	UserID    string `gorm:"not null;index;size:255" json:"userId"`
	// CredentialID is the base64url (unpadded) credential ID. The size is 768 characters (576 raw bytes, far
	// above the credential IDs authenticators issue) because MySQL limits an index key to 3072 bytes and
	// utf8mb4 reserves 4 bytes per character: a longer column cannot be indexed there.
	CredentialID string `gorm:"not null;index;size:768;uniqueIndex:idx_passkey_credential_id_unique" json:"credentialID"`
	Counter      int64  `gorm:"not null;default:0" json:"counter"`
	// DeviceType is "singleDevice" or "multiDevice".
	DeviceType string `gorm:"not null;size:32" json:"deviceType"`
	BackedUp   bool   `gorm:"not null;default:false" json:"backedUp"`
	// Transports is the comma separated list of authenticator transports ("internal,hybrid").
	Transports *string    `json:"transports"`
	CreatedAt  *time.Time `json:"createdAt"`
	AAGUID     *string    `gorm:"size:64" json:"aaguid"`
}

// CredentialIDUniqueIndex is the unique index on the credential ID (WebAuthn: a credential ID is registered
// once). It is declared on the struct tag so AutoMigrate and Atlas both create it.
const CredentialIDUniqueIndex = "idx_passkey_credential_id_unique"

// PasskeyModels returns pointers to the passkey plugin's GORM models.
func PasskeyModels() []any { return []any{&Passkey{}} }

func init() { naming.Register(coremodels.ModelPasskey, &Passkey{}) }

// TableName implements schema.TablerWithNamer (see the naming package).
func (Passkey) TableName(n schema.Namer) string { return naming.TableFor(n, coremodels.ModelPasskey) }
