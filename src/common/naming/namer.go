package naming

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"

	"gorm.io/gorm/schema"
)

// Namer is a schema.Namer that wraps the host's namer. goauth's tables and columns are resolved by the
// goauth rules (preset, prefix, overrides); every other table, join table and constraint name is delegated
// to the host's namer unchanged.
type Namer struct {
	host schema.Namer
	cfg  Config

	models     []*modelInfo
	keyToTable map[string]string            // model key -> table
	tableToKey map[string]string            // table -> model key
	columns    map[string]map[string]string // model key -> Go field name -> column
}

// Wrap builds the Namer around the host's namer (nil = GORM's default schema.NamingStrategy). If host is
// already a goauth Namer it is unwrapped first, so wrapping never nests.
func Wrap(host schema.Namer, cfg Config) *Namer {
	if host == nil {
		host = schema.NamingStrategy{}
	}
	if inner, ok := host.(*Namer); ok {
		host = inner.host
	}
	n := &Namer{
		host:       host,
		cfg:        normalize(cfg),
		models:     registered(),
		keyToTable: map[string]string{},
		tableToKey: map[string]string{},
		columns:    map[string]map[string]string{},
	}
	for _, m := range n.models {
		table := n.resolveTable(m)
		n.keyToTable[m.key] = table
		if _, taken := n.tableToKey[table]; !taken {
			n.tableToKey[table] = m.key
		}
		cols := make(map[string]string, len(m.logical))
		for goField := range m.logical {
			cols[goField] = n.resolveColumn(m, table, goField)
		}
		n.columns[m.key] = cols
	}
	return n
}

// normalize copies the config so later mutation by the caller cannot change the Namer, and drops empty entries.
func normalize(cfg Config) Config {
	out := cfg
	out.TableNames = nil
	for k, v := range cfg.TableNames {
		if v == "" {
			continue
		}
		if out.TableNames == nil {
			out.TableNames = map[string]string{}
		}
		out.TableNames[k] = v
	}
	out.Columns = nil
	for model, fields := range cfg.Columns {
		for f, col := range fields {
			if col == "" {
				continue
			}
			if out.Columns == nil {
				out.Columns = map[string]map[string]string{}
			}
			if out.Columns[model] == nil {
				out.Columns[model] = map[string]string{}
			}
			out.Columns[model][f] = col
		}
	}
	return out
}

// SameConfig reports whether two configurations resolve to identical names.
func SameConfig(a, b Config) bool {
	return reflect.DeepEqual(normalize(a), normalize(b))
}

// Config returns the (normalized) configuration of the Namer.
func (n *Namer) Config() Config { return n.cfg }

// Host returns the wrapped host namer.
func (n *Namer) Host() schema.Namer { return n.host }

// GoAuthNamer lets Unwrap-style lookups find the Namer behind another namer.
func (n *Namer) GoAuthNamer() *Namer { return n }

// lookupTableOverride finds the TableNames entry of a model by key, Go struct name or case-insensitive key.
func (n *Namer) lookupTableOverride(m *modelInfo) (string, bool) {
	if v, ok := n.cfg.TableNames[m.key]; ok {
		return v, true
	}
	if v, ok := n.cfg.TableNames[m.goName]; ok {
		return v, true
	}
	for k, v := range n.cfg.TableNames {
		if strings.EqualFold(k, m.key) || strings.EqualFold(k, m.goName) {
			return v, true
		}
	}
	return "", false
}

// resolveTable computes the table of one model.
func (n *Namer) resolveTable(m *modelInfo) string {
	// Step 1: an explicit TableNames override wins
	if v, ok := n.lookupTableOverride(m); ok {
		return n.cfg.TablePrefix + v
	}
	// Step 2: the GORM preset asks the host namer, as it would for a host struct of the same name
	if n.cfg.Preset == PresetGORM {
		return n.cfg.TablePrefix + n.host.TableName(m.goName)
	}
	// Step 3: better-auth's model name
	return n.cfg.TablePrefix + m.key
}

// columnExceptions are Go field names whose better-auth column differs from GORM's default snake_case.
var columnExceptions = map[string]string{
	"AAGUID": "aaguid", // GORM would split it into aa_guid; existing databases (and better-auth) use aaguid
}

// resolveColumn computes the column of one field.
func (n *Namer) resolveColumn(m *modelInfo, table, goField string) string {
	// Step 1: explicit overrides, by Go field name first, then by logical name
	if fields, ok := n.cfg.Columns[m.key]; ok {
		if c, ok := fields[goField]; ok {
			return c
		}
		if c, ok := fields[m.logical[goField]]; ok {
			return c
		}
	}
	// Step 2: the GORM preset delegates to the host namer
	if n.cfg.Preset == PresetGORM {
		return n.host.ColumnName(table, goField)
	}
	// Step 3: better-auth names, camelCase or snake_case
	if n.cfg.ColumnCase == ColumnCamel {
		return camelColumn(m.logical[goField])
	}
	if c, ok := columnExceptions[goField]; ok {
		return c
	}
	return snake(goField)
}

// camelColumn keeps better-auth's field spelling (emailVerified) and only camel-cases snake_case json names.
func camelColumn(logical string) string {
	if strings.Contains(logical, "_") {
		return camel(logical)
	}
	return logical
}

// Table returns the table of the goauth model with the given better-auth model name.
func (n *Namer) Table(key string) string {
	if t, ok := n.keyToTable[key]; ok {
		return t
	}
	// unknown model (its package is not linked): behave like the preset would
	return n.cfg.TablePrefix + key
}

// Tables returns model key -> table for every registered goauth model.
func (n *Namer) Tables() map[string]string {
	out := make(map[string]string, len(n.keyToTable))
	for k, v := range n.keyToTable {
		out[k] = v
	}
	return out
}

// Validate checks the configuration: every registered model resolves to its own table, and the Columns
// overrides name existing models and fields.
func (n *Namer) Validate() error {
	// Step 1: two goauth models must not share a table
	seen := map[string]string{}
	var clashes []string
	keys := make([]string, 0, len(n.keyToTable))
	for k := range n.keyToTable {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t := n.keyToTable[k]
		if other, ok := seen[t]; ok {
			clashes = append(clashes, fmt.Sprintf("%q and %q both map to table %q", other, k, t))
			continue
		}
		seen[t] = k
	}
	if len(clashes) > 0 {
		return fmt.Errorf("goauth naming: table collision: %s", strings.Join(clashes, "; "))
	}
	// Step 2: Columns overrides must name a known field (a typo would silently keep the default column)
	for model, fields := range n.cfg.Columns {
		m := n.model(model)
		if m == nil {
			continue
		}
		for f := range fields {
			if !m.hasField(f) {
				return fmt.Errorf("goauth naming: Columns[%q] has no field %q", model, f)
			}
		}
	}
	// Step 3: two fields of one model must not share a column
	for _, m := range n.models {
		used := map[string]string{}
		fields := make([]string, 0, len(n.columns[m.key]))
		for f := range n.columns[m.key] {
			if !m.isColumnField(f) {
				continue
			}
			fields = append(fields, f)
		}
		sort.Strings(fields)
		for _, f := range fields {
			c := n.columns[m.key][f]
			if other, ok := used[c]; ok {
				return fmt.Errorf("goauth naming: model %q: fields %s and %s both map to column %q", m.key, other, f, c)
			}
			used[c] = f
		}
	}
	return nil
}

func (n *Namer) model(keyOrGoName string) *modelInfo {
	for _, m := range n.models {
		if m.key == keyOrGoName || m.goName == keyOrGoName || strings.EqualFold(m.key, keyOrGoName) {
			return m
		}
	}
	return nil
}

func (m *modelInfo) hasField(name string) bool {
	if _, ok := m.logical[name]; ok {
		return true
	}
	for _, l := range m.logical {
		if l == name {
			return true
		}
	}
	return false
}

// isColumnField reports whether a Go field is a persisted column (not a relation or a slice of models).
func (m *modelInfo) isColumnField(goField string) bool {
	f, ok := m.field(goField)
	if !ok {
		return false
	}
	if f.Tag.Get("gorm") == "-" {
		return false
	}
	t := f.Type
	for t.Kind() == reflect.Ptr || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	// relations to other structs (time.Time is a column)
	if t.Kind() == reflect.Struct && t.PkgPath() != "time" && t.Name() != "Time" {
		return false
	}
	return true
}

func (m *modelInfo) field(goField string) (reflect.StructField, bool) {
	var find func(t reflect.Type) (reflect.StructField, bool)
	find = func(t reflect.Type) (reflect.StructField, bool) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.Anonymous && f.Type.Kind() == reflect.Struct {
				if sf, ok := find(f.Type); ok {
					return sf, true
				}
				continue
			}
			if f.Name == goField {
				return f, true
			}
		}
		return reflect.StructField{}, false
	}
	return find(m.typ)
}

// ---- schema.Namer ----

// TableName names a table of a struct without its own TableName method: a host model.
func (n *Namer) TableName(table string) string { return n.host.TableName(table) }

// SchemaName delegates to the host.
func (n *Namer) SchemaName(table string) string { return n.host.SchemaName(table) }

// ColumnName names goauth's columns by the goauth rules and every other table's by the host's namer.
func (n *Namer) ColumnName(table, column string) string {
	if key, ok := n.tableToKey[table]; ok {
		if c, ok := n.columns[key][column]; ok {
			return c
		}
	}
	return n.host.ColumnName(table, column)
}

// JoinTableName delegates to the host.
func (n *Namer) JoinTableName(joinTable string) string { return n.host.JoinTableName(joinTable) }

// RelationshipFKName delegates to the host.
func (n *Namer) RelationshipFKName(rel schema.Relationship) string {
	return n.host.RelationshipFKName(rel)
}

// CheckerName delegates to the host.
func (n *Namer) CheckerName(table, column string) string { return n.host.CheckerName(table, column) }

// IndexName delegates to the host.
func (n *Namer) IndexName(table, column string) string { return n.host.IndexName(table, column) }

// UniqueName delegates to the host.
func (n *Namer) UniqueName(table, column string) string { return n.host.UniqueName(table, column) }

// ---- model -> table resolution ----

// defaultNamer is the Namer of the most recently configured installation (SetDefault).
var defaultNamer atomic.Pointer[Namer]

// SetDefault records n as the fallback used by models parsed with a namer that is not (and does not wrap) a
// goauth Namer, e.g. Atlas's plain loader.
func SetDefault(n *Namer) { defaultNamer.Store(n) }

// builtin is the BetterAuth-preset fallback used before anything was configured.
var builtin atomic.Pointer[Namer]

func fallback() *Namer {
	if d := defaultNamer.Load(); d != nil {
		return d
	}
	if b := builtin.Load(); b != nil && len(b.models) == len(registered()) {
		return b
	}
	b := Wrap(nil, Config{})
	builtin.Store(b)
	return b
}

// From finds the goauth Namer behind a schema.Namer (it may be wrapped by another namer exposing Unwrap).
func From(namer schema.Namer) (*Namer, bool) {
	for i := 0; namer != nil && i < 8; i++ {
		switch v := namer.(type) {
		case *Namer:
			return v, true
		case interface{ GoAuthNamer() *Namer }:
			return v.GoAuthNamer(), true
		case interface{ Unwrap() schema.Namer }:
			namer = v.Unwrap()
		default:
			return nil, false
		}
	}
	return nil, false
}

// TableFor is the body of every goauth model's TableName(schema.Namer) method.
func TableFor(namer schema.Namer, key string) string {
	// Step 1: the namer of the database being parsed carries this installation's configuration
	if n, ok := From(namer); ok {
		return n.Table(key)
	}
	// Step 2: otherwise the most recently configured installation, then better-auth's defaults
	return fallback().Table(key)
}
