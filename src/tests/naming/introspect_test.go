package naming_test

import (
	"fmt"
	"sort"
	"strings"

	"gorm.io/gorm"
)

// This file introspects a database through gorm's Migrator (plus information_schema / pragma for foreign
// keys) so the same assertions run on SQLite, PostgreSQL and MySQL.

// tableNames lists the user tables of the database, sorted.
func tableNames(db *gorm.DB) []string {
	all, _ := db.Migrator().GetTables()
	var out []string
	for _, n := range all {
		if !strings.HasPrefix(n, "sqlite_") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// columnNames lists the column names of a table, sorted.
func columnNames(db *gorm.DB, table string) []string {
	cts, _ := db.Migrator().ColumnTypes(table)
	var out []string
	for _, c := range cts {
		out = append(out, c.Name())
	}
	sort.Strings(out)
	return out
}

// foreignKeys lists the foreign keys of a table as "table.from->refTable.refColumn", sorted.
func foreignKeys(db *gorm.DB, table string) []string {
	var rows []struct{ From, RefTable, RefCol string }
	switch db.Dialector.Name() {
	case "sqlite":
		db.Raw("select `from` as `from`, `table` as ref_table, `to` as ref_col from pragma_foreign_key_list(?)", table).Scan(&rows)
	case "mysql":
		db.Raw("select column_name as `from`, referenced_table_name as ref_table, referenced_column_name as ref_col "+
			"from information_schema.key_column_usage where table_schema = database() and table_name = ? and referenced_table_name is not null", table).Scan(&rows)
	case "postgres":
		db.Raw(`select kcu.column_name as "from", ccu.table_name as ref_table, ccu.column_name as ref_col
			from information_schema.table_constraints tc
			join information_schema.key_column_usage kcu on kcu.constraint_name = tc.constraint_name and kcu.table_schema = tc.table_schema
			join information_schema.constraint_column_usage ccu on ccu.constraint_name = tc.constraint_name and ccu.table_schema = tc.table_schema
			where tc.constraint_type = 'FOREIGN KEY' and tc.table_schema = current_schema() and tc.table_name = ?`, table).Scan(&rows)
	}
	var out []string
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%s.%s->%s.%s", table, r.From, r.RefTable, r.RefCol))
	}
	sort.Strings(out)
	return out
}

// indexInfo is a named index with its columns.
type indexInfo struct {
	Name   string
	Unique bool
	Cols   []string
}

// indexes lists the indexes of a table (the primary key and sqlite's auto indexes excluded), sorted by name.
func indexes(db *gorm.DB, table string) []indexInfo {
	idx, _ := db.Migrator().GetIndexes(table)
	var out []indexInfo
	for _, i := range idx {
		if pk, _ := i.PrimaryKey(); pk || strings.HasPrefix(i.Name(), "sqlite_autoindex") || strings.EqualFold(i.Name(), "PRIMARY") {
			continue
		}
		u, _ := i.Unique()
		out = append(out, indexInfo{i.Name(), u, i.Columns()})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out
}

// dumpSchema renders every table (columns with nullability, indexes, foreign keys) as sorted text. SQLite
// keeps its exact type dump (the golden); the other engines use the Migrator's neutral view.
func dumpSchema(db *gorm.DB) string {
	if db.Dialector.Name() == "sqlite" {
		return dumpSQLiteSchema(db)
	}
	var sb strings.Builder
	for _, tb := range tableNames(db) {
		fmt.Fprintf(&sb, "T %s\n", tb)
		cts, _ := db.Migrator().ColumnTypes(tb)
		var cols []string
		for _, c := range cts {
			nullable, _ := c.Nullable()
			cols = append(cols, fmt.Sprintf("%s %s null=%v", c.Name(), strings.ToLower(c.DatabaseTypeName()), nullable))
		}
		sort.Strings(cols)
		for _, c := range cols {
			fmt.Fprintf(&sb, "  C %s\n", c)
		}
		for _, i := range indexes(db, tb) {
			fmt.Fprintf(&sb, "  I %s u=%v (%s)\n", i.Name, i.Unique, strings.Join(i.Cols, ","))
		}
		for _, f := range foreignKeys(db, tb) {
			fmt.Fprintf(&sb, "  F %s\n", f)
		}
	}
	return sb.String()
}

// dumpSQLiteSchema is the exact SQLite dump the default-schema golden is written against.
func dumpSQLiteSchema(db *gorm.DB) string {
	var sb strings.Builder
	for _, tb := range tableNames(db) {
		var cols []struct {
			Name, Type string
			Notnull    int
		}
		db.Raw(fmt.Sprintf("select name, type, `notnull` from pragma_table_info('%s')", tb)).Scan(&cols)
		var names []string
		for _, c := range cols {
			names = append(names, fmt.Sprintf("%s %s nn=%d", c.Name, strings.ToLower(c.Type), c.Notnull))
		}
		sort.Strings(names)
		fmt.Fprintf(&sb, "T %s\n", tb)
		for _, n := range names {
			fmt.Fprintf(&sb, "  C %s\n", n)
		}
		var idx []struct {
			Name   string
			Unique int
		}
		db.Raw(fmt.Sprintf("select name, `unique` from pragma_index_list('%s')", tb)).Scan(&idx)
		var lines []string
		for _, i := range idx {
			var ic []string
			db.Raw(fmt.Sprintf("select name from pragma_index_info('%s') order by seqno", i.Name)).Scan(&ic)
			lines = append(lines, fmt.Sprintf("%s u=%d (%s)", i.Name, i.Unique, strings.Join(ic, ",")))
		}
		sort.Strings(lines)
		for _, l := range lines {
			fmt.Fprintf(&sb, "  I %s\n", l)
		}
		for _, l := range foreignKeys(db, tb) {
			fmt.Fprintf(&sb, "  F %s\n", l)
		}
	}
	return sb.String()
}
