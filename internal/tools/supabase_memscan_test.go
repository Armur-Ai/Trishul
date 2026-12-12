package internal

import "testing"

// sqlCheckIDs extracts the check_id of every finding for assertions.
func sqlCheckIDs(fs []map[string]interface{}) []string {
	var out []string
	for _, f := range fs {
		if id, ok := f["check_id"].(string); ok {
			out = append(out, id)
		}
	}
	return out
}

func hasSQLCheckID(fs []map[string]interface{}, id string) bool {
	for _, c := range sqlCheckIDs(fs) {
		if c == id {
			return true
		}
	}
	return false
}

func TestScanSQLContent_FlagsOpenTable(t *testing.T) {
	src := "CREATE TABLE profiles (id int);\n"
	fs := ScanSQLContent("supabase/migrations/0001_init.sql", src)
	if !hasSQLCheckID(fs, "SUPABASE-RLS-001") {
		t.Fatalf("expected SUPABASE-RLS-001 for an open table; got %v", sqlCheckIDs(fs))
	}
}

func TestScanSQLContent_PatchedTableIsClean(t *testing.T) {
	// The autofix for RLS-001 appends an ENABLE ROW LEVEL SECURITY statement.
	src := "CREATE TABLE profiles (id int);\nALTER TABLE profiles ENABLE ROW LEVEL SECURITY;"
	fs := ScanSQLContent("supabase/migrations/0001_init.sql", src)
	if hasSQLCheckID(fs, "SUPABASE-RLS-001") {
		t.Fatalf("patched migration must not flag RLS-001; got %v", sqlCheckIDs(fs))
	}
}

func TestScanSQLContent_Deterministic(t *testing.T) {
	src := "CREATE TABLE a (id int);\nCREATE TABLE b (id int);\n"
	a := sqlCheckIDs(ScanSQLContent("m.sql", src))
	b := sqlCheckIDs(ScanSQLContent("m.sql", src))
	if len(a) != len(b) {
		t.Fatalf("non-deterministic length: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("non-deterministic at %d: %q vs %q", i, a[i], b[i])
		}
	}
	if len(a) != 2 {
		t.Fatalf("expected 2 findings (one per open table), got %d", len(a))
	}
}

func TestScanSQLContent_ReportsGivenPath(t *testing.T) {
	fs := ScanSQLContent("db/x.sql", "CREATE TABLE t (id int);")
	if len(fs) == 0 {
		t.Fatal("expected a finding")
	}
	if p, _ := fs[0]["path"].(string); p != "db/x.sql" {
		t.Fatalf("finding path = %q, want db/x.sql", p)
	}
}
