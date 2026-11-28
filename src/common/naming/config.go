// Package naming resolves the table and column names of goauth's GORM models.
//
// goauth never replaces the host's gorm.Config.NamingStrategy: it wraps it in a Namer that answers for
// goauth's own tables (according to the configured Preset, prefix, table and column overrides) and
// delegates everything else (host models, join tables, index and constraint names) to the host's namer.
// Every goauth model implements schema.TablerWithNamer through TableFor, so the table name follows the
// namer of the *gorm.DB the model is parsed on and two databases may use different configurations in one
// process.
package naming

// Preset selects where goauth's table and column names come from.
type Preset int

const (
	// PresetBetterAuth (the zero value) uses better-auth's names: tables user, session, account,
	// verification, organization, member, invitation, team, teamMember, organizationRole, jwks,
	// twoFactor, passkey and snake_case columns. Databases shared with TypeScript better-auth keep working.
	PresetBetterAuth Preset = iota
	// PresetGORM lets the host's NamingStrategy name goauth's tables and columns, exactly like host models
	// (e.g. users, sessions, team_members). Use it when the database is not shared with better-auth.
	PresetGORM
)

// String returns the preset name.
func (p Preset) String() string {
	switch p {
	case PresetBetterAuth:
		return "betterauth"
	case PresetGORM:
		return "gorm"
	}
	return "unknown"
}

// ColumnCase selects the column spelling of the BetterAuth preset.
type ColumnCase int

const (
	// ColumnSnake (the zero value) names columns user_id, email_verified, ... (goauth's historical layout).
	ColumnSnake ColumnCase = iota
	// ColumnCamel names columns after better-auth's field names: userId, emailVerified, ...
	ColumnCamel
)

// Config is the naming configuration of one goauth installation.
type Config struct {
	// Preset selects the base naming (default PresetBetterAuth).
	Preset Preset
	// ColumnCase only applies to PresetBetterAuth (default ColumnSnake).
	ColumnCase ColumnCase
	// TablePrefix is prepended to every goauth table name.
	TablePrefix string
	// TableNames overrides tables per better-auth model name (e.g. {"user": "app_users"}). The Go struct
	// name ("User") is accepted as a key too. The prefix is still applied.
	TableNames map[string]string
	// Columns overrides columns per model and field: model key (better-auth model name, e.g. "user") ->
	// logical field name (the json name, e.g. "emailVerified"; the Go field name "EmailVerified" is accepted
	// too) -> column name. It wins over the preset.
	Columns map[string]map[string]string
}
