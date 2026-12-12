package prgate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Armur-Ai/Trishul/pkg/sarif"
)

// result builds a minimal SARIF result at uri:line for ruleID.
func result(ruleID, uri string, line int, msg string) sarif.Result {
	return sarif.Result{
		RuleID:  ruleID,
		Message: sarif.Message{Text: msg},
		Locations: []sarif.Location{{
			PhysicalLocation: sarif.PhysicalLocation{
				ArtifactLocation: sarif.ArtifactLocation{URI: uri},
				Region:           &sarif.Region{StartLine: line},
			},
		}},
	}
}

func logWith(results ...sarif.Result) *sarif.Log {
	return &sarif.Log{Runs: []sarif.Run{{Results: results}}}
}

func TestAttachFixes_AddsFixForFixableFinding(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.py"), []byte("DEBUG = True\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	log := logWith(result("EXPLOIT-DJANGO-DEBUG-001", "settings.py", 1, "debug on"))
	AttachFixes(log, dir)

	fixes := log.Runs[0].Results[0].Fixes
	if len(fixes) != 1 {
		t.Fatalf("want 1 fix, got %d", len(fixes))
	}
	ac := fixes[0].ArtifactChanges
	if len(ac) != 1 || ac[0].ArtifactLocation.URI != "settings.py" {
		t.Fatalf("artifact change wrong: %+v", ac)
	}
	rep := ac[0].Replacements[0]
	if rep.DeletedRegion.StartLine != 1 || rep.DeletedRegion.EndLine != 1 {
		t.Errorf("region=%+v", rep.DeletedRegion)
	}
	if rep.InsertedContent == nil || rep.InsertedContent.Text != "DEBUG = False" {
		t.Errorf("inserted=%+v", rep.InsertedContent)
	}
}

func TestAttachFixes_NoFixerNoEntry(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("x := 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	log := logWith(result("SOME-RULE-WITH-NO-FIXER", "a.go", 1, "msg"))
	AttachFixes(log, dir)
	if len(log.Runs[0].Results[0].Fixes) != 0 {
		t.Error("a rule with no fixer must not get a fixes[] entry")
	}
}

func TestAttachFixes_PatternAbsentNoEntry(t *testing.T) {
	dir := t.TempDir()
	// Fixable rule, but the flagged line has nothing to flip.
	if err := os.WriteFile(filepath.Join(dir, "settings.py"), []byte("DEBUG = False\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	log := logWith(result("EXPLOIT-DJANGO-DEBUG-001", "settings.py", 1, "debug on"))
	AttachFixes(log, dir)
	if len(log.Runs[0].Results[0].Fixes) != 0 {
		t.Error("no applicable patch must not produce a fixes[] entry")
	}
}

func TestAttachFixes_UnreadableFileNoEntry(t *testing.T) {
	dir := t.TempDir()
	log := logWith(result("EXPLOIT-DJANGO-DEBUG-001", "does-not-exist.py", 1, "debug on"))
	AttachFixes(log, dir) // must not panic
	if len(log.Runs[0].Results[0].Fixes) != 0 {
		t.Error("missing source must not produce a fixes[] entry")
	}
}

func TestAttachFixes_RefusesPathTraversal(t *testing.T) {
	dir := t.TempDir()
	// A secret outside the checkout; a malicious URI must not reach it.
	outside := filepath.Join(filepath.Dir(dir), "escape-target.py")
	if err := os.WriteFile(outside, []byte("DEBUG = True\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(outside)
	log := logWith(result("EXPLOIT-DJANGO-DEBUG-001", "../escape-target.py", 1, "debug on"))
	AttachFixes(log, dir)
	if len(log.Runs[0].Results[0].Fixes) != 0 {
		t.Error("a ..-traversal URI must be refused, not read")
	}
}

func TestAttachFixes_Deterministic(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.py"), []byte("DEBUG = True\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := logWith(result("EXPLOIT-DJANGO-DEBUG-001", "settings.py", 1, "debug on"))
	b := logWith(result("EXPLOIT-DJANGO-DEBUG-001", "settings.py", 1, "debug on"))
	AttachFixes(a, dir)
	AttachFixes(b, dir)
	ra, rb := a.Runs[0].Results[0], b.Runs[0].Results[0]
	if ra.Fixes[0].ArtifactChanges[0].Replacements[0].InsertedContent.Text !=
		rb.Fixes[0].ArtifactChanges[0].Replacements[0].InsertedContent.Text {
		t.Error("AttachFixes should be deterministic")
	}
}

func TestAttachFixes_NilLogSafe(t *testing.T) {
	AttachFixes(nil, t.TempDir()) // must not panic
}

func TestAttachFixes_EmitsVerifiedSupabaseFix(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "0001.sql"), []byte("CREATE TABLE profiles (id int);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A correct message names the actual open table, so the appended ENABLE
	// clears the finding and the in-memory rescan verifies it.
	msg := "Table \"profiles\" is created without `ENABLE ROW LEVEL SECURITY`; the data layer is open."
	log := logWith(result("SUPABASE-RLS-001", "0001.sql", 1, msg))
	AttachFixes(log, dir)
	if len(log.Runs[0].Results[0].Fixes) != 1 {
		t.Fatalf("a verified fix should be attached; got %d", len(log.Runs[0].Results[0].Fixes))
	}
}

func TestAttachFixes_WithholdsUnverifiedSupabaseFix(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "0001.sql"), []byte("CREATE TABLE profiles (id int);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The message names the WRONG table, so the fixer appends an ENABLE for a
	// table that isn't the open one: "profiles" stays open, the rescan still
	// flags RLS-001, and the unverified fix must be withheld.
	msg := "Table \"ghost\" is created without `ENABLE ROW LEVEL SECURITY`; the data layer is open."
	log := logWith(result("SUPABASE-RLS-001", "0001.sql", 1, msg))
	AttachFixes(log, dir)
	if len(log.Runs[0].Results[0].Fixes) != 0 {
		t.Fatalf("an unverified fix must be withheld; got %d fixes", len(log.Runs[0].Results[0].Fixes))
	}
}
