package gormutil

import (
	"errors"
	"regexp"
	"strings"

	"gorm.io/gorm"
)

var (
	// SQLite: "UNIQUE constraint failed: users.username" (several columns are comma separated)
	sqliteUniqueRe = regexp.MustCompile(`(?i)unique constraint failed: (.+)$`)
	// Postgres: `duplicate key value violates unique constraint "idx_users_username"` (the offending value only
	// appears in the detail, which is not part of the error text)
	postgresUniqueRe = regexp.MustCompile(`(?i)violates unique constraint "([^"]+)"`)
	// MySQL: "Duplicate entry 'value' for key 'users.idx_users_username'" (older servers: 'idx_users_username');
	// the greedy prefix skips any "' for key '" inside the value
	mysqlUniqueRe = regexp.MustCompile(`(?is)^.*duplicate entry .* for key '([^']+)'`)
)

// IsUniqueViolation reports whether err is a unique-constraint violation: GORM's translated ErrDuplicatedKey
// (Config.TranslateError), or the SQLite / Postgres / MySQL driver message when translation is off.
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || // SQLite, Postgres ("violates unique constraint")
		strings.Contains(msg, "duplicate key") || // Postgres
		strings.Contains(msg, "duplicate entry") // MySQL
}

// IsUniqueViolationOn reports whether err is a unique-constraint violation on the column of Go field `field`
// of model (resolved through the naming strategy, so column renames apply). Only the constraint, index or
// column named by the driver is matched, never the rejected value, so a value that happens to contain the
// column name cannot cause a false positive. GORM's translated ErrDuplicatedKey (TranslateError) replaces the
// driver error and so names no column: it is a violation (IsUniqueViolation) but never "on" a specific column here.
func IsUniqueViolationOn(db *gorm.DB, model any, field string, err error) bool {
	if !IsUniqueViolation(err) {
		return false
	}
	// Step 1: the column and the unique indexes covering it
	col := Col(db, model, field).Name
	names := map[string]bool{strings.ToLower(col): true}
	stmt := &gorm.Statement{DB: db}
	if perr := stmt.Parse(model); perr == nil {
		for _, idx := range stmt.Schema.ParseIndexes() {
			if idx.Class != "UNIQUE" || len(idx.Fields) != 1 || idx.Fields[0].DBName != col {
				continue
			}
			names[strings.ToLower(idx.Name)] = true
		}
	}
	// Step 2: pull the constraint / index / column names out of the driver message
	msg := err.Error()
	var found []string
	if m := sqliteUniqueRe.FindStringSubmatch(msg); m != nil {
		for _, c := range strings.Split(m[1], ",") {
			c = strings.ToLower(strings.TrimSpace(c))
			if i := strings.LastIndex(c, "."); i >= 0 {
				c = c[i+1:]
			}
			found = append(found, c)
		}
	} else if m := postgresUniqueRe.FindStringSubmatch(msg); m != nil {
		found = append(found, strings.ToLower(m[1]))
	} else if m := mysqlUniqueRe.FindStringSubmatch(msg); m != nil {
		key := strings.ToLower(m[1])
		if i := strings.Index(key, "."); i >= 0 {
			key = key[i+1:]
		}
		found = append(found, key)
	}
	// Step 3: a match is the column, a unique index on it, or (default index naming) an index named after it
	for _, f := range found {
		if names[f] || strings.HasSuffix(f, "_"+strings.ToLower(col)) {
			return true
		}
	}
	return false
}
