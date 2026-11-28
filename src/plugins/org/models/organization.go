package models

import (
	"time"

	"github.com/better-go-auth/goauth/src/common/naming"
	coremodels "github.com/better-go-auth/goauth/src/models"
	"gorm.io/gorm/schema"
)

type OrgStatus string

const (
	OrgStatusActive    OrgStatus = "active"
	OrgStatusInactive  OrgStatus = "inactive"
	OrgStatusSuspended OrgStatus = "suspended"
	OrgStatusPending   OrgStatus = "pending"
)

// Organization is better-auth's `organization` model plus goauth's approval workflow.
type Organization struct {
	// ===== better-auth fields =====
	coremodels.Base         // id, createdAt, updatedAt
	Name            string  `json:"name"     gorm:"not null"             bun:"name,notnull"`
	Slug            string  `json:"slug"     gorm:"uniqueIndex;not null;size:255" bun:"slug,notnull,unique"`
	Logo            *string `json:"logo"                bun:"logo"`
	Metadata        *string `json:"metadata"            bun:"metadata"` // JSON string

	// ===== goauth fields (not in better-auth) =====
	Status OrgStatus `json:"status" gorm:"not null;default:active" bun:"status,notnull,default:active"`
	// CreatedBy is the creator and initial owner; empty for organizations created by better-auth.
	CreatedBy string `json:"createdBy" gorm:"index" bun:"created_by"`
	// OrgType is the organization type or category (e.g. personal, business, enterprise).
	OrgType *string `json:"orgType,omitempty" gorm:"size:255" bun:"org_type"`

	// Sessions only declares the session.activeOrganizationId foreign key.
	Sessions []coremodels.Session `json:"-" gorm:"foreignKey:ActiveOrganizationID;constraint:OnDelete:SET NULL"`
}

// OrgMemberRole defines the roles available within an organization.
type OrgMemberRole string

func (s OrgMemberRole) Str() string { return string(s) }

const (
	OrgRoleOwner  OrgMemberRole = "owner"
	OrgRoleAdmin  OrgMemberRole = "admin"
	OrgRoleMember OrgMemberRole = "member"
)

// Member is better-auth's `member` model: a user's role in an organization.
type Member struct {
	// ===== better-auth fields =====
	coremodels.Base // id, createdAt (updatedAt is a goauth extra)
	// (OrganizationID, UserID) is unique: one membership per user and organization, so concurrent invitation
	// accepts cannot both insert (the index name idx_member_org_user is kept from earlier releases).
	OrganizationID string        `json:"organizationId" gorm:"not null;index;uniqueIndex:idx_member_org_user,priority:1" bun:"organization_id,notnull"`
	UserID         string        `json:"userId"         gorm:"not null;index;uniqueIndex:idx_member_org_user,priority:2" bun:"user_id,notnull"`
	Role           OrgMemberRole `json:"role"           gorm:"not null;default:member" bun:"role,notnull,default:member"`

	// ===== goauth fields (not in better-auth) =====
	Organization *Organization    `json:"organization,omitempty" gorm:"foreignKey:OrganizationID;constraint:OnDelete:CASCADE" bun:"rel:belongs-to,join:organization_id=id"`
	User         *coremodels.User `json:"user,omitempty"         gorm:"foreignKey:UserID"                                    bun:"rel:belongs-to,join:user_id=id"`
}

// InvitationStatus tracks the state of an invitation.
type InvitationStatus string

const (
	InvitationPending  InvitationStatus = "pending"
	InvitationAccepted InvitationStatus = "accepted"
	InvitationRejected InvitationStatus = "rejected"
	InvitationCanceled InvitationStatus = "canceled"
	InvitationExpired  InvitationStatus = "expired"
)

// Invitation is better-auth's `invitation` model.
type Invitation struct {
	// ===== better-auth fields =====
	coremodels.Base                  // id, createdAt (updatedAt is a goauth extra)
	OrganizationID  string           `json:"organizationId" gorm:"not null;index"           bun:"organization_id,notnull"`
	Email           string           `json:"email"          gorm:"not null;index"           bun:"email,notnull"`
	Role            OrgMemberRole    `json:"role"           gorm:"not null;default:member"  bun:"role,notnull,default:member"`
	TeamID          *string          `json:"teamId,omitempty"                               bun:"team_id"`
	Status          InvitationStatus `json:"status"         gorm:"not null;default:pending" bun:"status,notnull,default:pending"`
	ExpiresAt       time.Time        `json:"expiresAt"      gorm:"not null"                 bun:"expires_at,notnull"`
	InviterID       string           `json:"inviterId"      gorm:"not null;index"           bun:"inviter_id,notnull"`

	// ===== goauth fields (not in better-auth) =====
	// AcceptedByID / AcceptedAt record who accepted the invitation and when.
	AcceptedByID *string          `json:"acceptedById"           bun:"accepted_by_id"`
	AcceptedAt   *time.Time       `json:"acceptedAt"             bun:"accepted_at"`
	Organization *Organization    `json:"organization,omitempty" gorm:"foreignKey:OrganizationID;constraint:OnDelete:CASCADE" bun:"rel:belongs-to,join:organization_id=id"`
	Inviter      *coremodels.User `json:"inviter,omitempty"      gorm:"foreignKey:InviterID"                                 bun:"rel:belongs-to,join:inviter_id=id"`
}

// OrgPermission defines a fine-grained permission within an organization.
// To be deleted: replaced by better-auth's `organizationRole` table (dynamic access control).
// type OrgPermission struct {
// 	coremodels.Base
// 	OrganizationID string `json:"organizationId" gorm:"not null;index" bun:"organization_id,notnull"`
// 	Role           string `json:"role"           gorm:"not null"       bun:"role,notnull"`
// 	Resource       string `json:"resource"       gorm:"not null"       bun:"resource,notnull"` // e.g. "project", "billing"
// 	Action         string `json:"action"         gorm:"not null"       bun:"action,notnull"`   // e.g. "create", "read", "delete"
// }

// func (OrgPermission) TableName() string { return "org_permissions" }

// Team is better-auth's `team` model (opt-in via OrgConfig.Teams.Enabled).
type Team struct {
	// ===== better-auth fields =====
	coremodels.Base               // id, createdAt, updatedAt
	Name            string        `json:"name" gorm:"not null" bun:"name,notnull"`
	OrganizationID  string        `json:"organizationId" gorm:"not null;index" bun:"organization_id,notnull"`
	Organization    *Organization `json:"organization,omitempty" gorm:"foreignKey:OrganizationID;constraint:OnDelete:CASCADE" bun:"rel:belongs-to,join:organization_id=id"`
}

// TeamMember is better-auth's `teamMember` model (opt-in via OrgConfig.Teams.Enabled).
type TeamMember struct {
	// ===== better-auth fields =====
	coremodels.Base                  // id, createdAt
	TeamID          string           `json:"teamId" gorm:"not null;index" bun:"team_id,notnull"`
	UserID          string           `json:"userId" gorm:"not null;index" bun:"user_id,notnull"`
	Team            *Team            `json:"team,omitempty" gorm:"foreignKey:TeamID;constraint:OnDelete:CASCADE" bun:"rel:belongs-to,join:team_id=id"`
	User            *coremodels.User `json:"user,omitempty" gorm:"foreignKey:UserID" bun:"rel:belongs-to,join:user_id=id"`
}

// OrganizationRole is better-auth's `organizationRole` model for dynamic access control
// (opt-in via OrgConfig.DynamicAccessControl.Enabled). It replaces goauth's legacy OrgPermission
// (role/resource/action rows) with a single permission document per role.
type OrganizationRole struct {
	// ===== better-auth fields =====
	coremodels.Base               // id, createdAt, updatedAt
	OrganizationID  string        `json:"organizationId" gorm:"not null;size:191;uniqueIndex:idx_org_role" bun:"organization_id,notnull,unique:idx_org_role"`
	Role            string        `json:"role"           gorm:"not null;size:100;uniqueIndex:idx_org_role" bun:"role,notnull,unique:idx_org_role"`
	Permission      Permission    `json:"permission"     gorm:"serializer:json;type:text;not null" bun:"permission,notnull"` // JSON: e.g. {"project": ["create","read"]}
	Organization    *Organization `json:"organization,omitempty" gorm:"foreignKey:OrganizationID;constraint:OnDelete:CASCADE" bun:"rel:belongs-to,join:organization_id=id"`
	// extra field from `better-auth`
	Ops Operations `json:"ops,omitempty" gorm:"serializer:json;type:text" bun:"ops"`
}

// Pagination controls offset-based paginated queries.
type Pagination struct {
	Limit   int    `json:"limit"`
	Offset  int    `json:"offset"`
	SortBy  string `json:"sortBy"`  // column name
	SortDir string `json:"sortDir"` // "asc" | "desc"
}

// OrgModels returns pointers to the organization plugin's GORM models, parents before children.
func OrgModels() []any {
	return []any{&Organization{}, &Member{}, &Invitation{}, &Team{}, &TeamMember{}, &OrganizationRole{}}
}

func init() {
	naming.Register(coremodels.ModelOrganization, &Organization{})
	naming.Register(coremodels.ModelMember, &Member{})
	naming.Register(coremodels.ModelInvitation, &Invitation{})
	naming.Register(coremodels.ModelTeam, &Team{})
	naming.Register(coremodels.ModelTeamMember, &TeamMember{})
	naming.Register(coremodels.ModelOrganizationRole, &OrganizationRole{})
}

// TableName implements schema.TablerWithNamer (see the naming package).
func (Organization) TableName(n schema.Namer) string {
	return naming.TableFor(n, coremodels.ModelOrganization)
}

// TableName implements schema.TablerWithNamer.
func (Member) TableName(n schema.Namer) string { return naming.TableFor(n, coremodels.ModelMember) }

// TableName implements schema.TablerWithNamer.
func (Invitation) TableName(n schema.Namer) string {
	return naming.TableFor(n, coremodels.ModelInvitation)
}

// TableName implements schema.TablerWithNamer.
func (Team) TableName(n schema.Namer) string { return naming.TableFor(n, coremodels.ModelTeam) }

// TableName implements schema.TablerWithNamer.
func (TeamMember) TableName(n schema.Namer) string {
	return naming.TableFor(n, coremodels.ModelTeamMember)
}

// TableName implements schema.TablerWithNamer.
func (OrganizationRole) TableName(n schema.Namer) string {
	return naming.TableFor(n, coremodels.ModelOrganizationRole)
}
