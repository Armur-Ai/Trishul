package internal

// In-memory single-file rescan for the Supabase RLS analyzer. It reuses the
// exact replay core (splitSQLStatements → stripSQLComments → replayMigrations)
// that the dir-based scanner uses, so no rule logic is forked. It is used by
// autofix fix-validation to confirm that a patched migration no longer leaves
// the table's RLS open, without writing anything to disk.

// ScanSQLContent replays a single in-memory SQL file and returns its Supabase
// findings. relPath is the logical path reported in each finding's "path".
//
// Unlike RunSupabaseRLS it applies no project-context gate (isSupabaseProject):
// the caller is validating an already-flagged Supabase finding, so the file is
// evaluated directly. It never reads or writes the filesystem.
func ScanSQLContent(relPath, content string) []map[string]interface{} {
	stmts := splitSQLStatements(stripSQLComments(content))
	ordered := make([]orderedStmt, 0, len(stmts))
	for _, s := range stmts {
		ordered = append(ordered, orderedStmt{relPath: relPath, stmt: s})
	}
	return replayMigrations(ordered)
}
