// Package database — small helpers around database/sql to keep nullable-column
// writes and reads consistent. See tasks/lessons.md for the bidirectional
// sql.NullString lesson: nullable VARCHAR / FK columns need NullString on BOTH
// the read path (Scan target) AND the write path (Exec arg). An empty Go
// `string` passed as a write value gets stored as the literal '', which (a)
// violates FK constraints when the column references another table and (b)
// makes Scan into a plain `string` succeed-with-wrong-data instead of
// surfacing the empty.
package database

import "database/sql"

// NullString converts an empty Go string into a SQL NULL. Use for every
// nullable VARCHAR / FK column on the write path.
//
//   _, err := db.Exec("INSERT INTO t (workspace_id) VALUES ($1)", database.NullString(""))
//
// The read-path partner is sql.NullString directly:
//
//   var ws sql.NullString
//   row.Scan(&ws)
//   if ws.Valid { agent.WorkspaceID = ws.String }
func NullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
