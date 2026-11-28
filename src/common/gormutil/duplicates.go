package gormutil

import (
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// CountDuplicates counts the groups of rows of model that share the same values in the Go fields (the rows
// a unique index over those fields would reject). It returns the table name too, for error messages. It
// reports 0 when the table does not exist yet.
func CountDuplicates(db *gorm.DB, model any, fields ...string) (count int64, table string, err error) {
	// Step 1: resolve the physical table and columns through the schema (naming strategy applies)
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(model); err != nil {
		return 0, "", fmt.Errorf("parse %T: %w", model, err)
	}
	table = stmt.Schema.Table
	if !db.Migrator().HasTable(model) {
		return 0, table, nil
	}
	cols := make([]clause.Column, len(fields))
	args := []any{}
	sel, group := "", ""
	for i, f := range fields {
		cols[i] = Col(db, model, f)
		if i > 0 {
			sel += ", "
			group += ", "
		}
		sel += "?"
		group += "?"
	}
	for _, c := range cols {
		args = append(args, c)
	}
	args = append(args, clause.Table{Name: table})
	for _, c := range cols {
		args = append(args, c)
	}
	// Step 2: count the groups holding more than one row
	err = db.Raw("SELECT COUNT(*) FROM (SELECT "+sel+" FROM ? GROUP BY "+group+" HAVING COUNT(*) > 1) dup", args...).Scan(&count).Error
	if err != nil {
		return 0, table, fmt.Errorf("count duplicates in %s: %w", table, err)
	}
	return count, table, nil
}
