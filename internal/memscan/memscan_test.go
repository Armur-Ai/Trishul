package memscan

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/autofix"
)

func has(hits []autofix.Hit, ruleID string) bool {
	for _, h := range hits {
		if h.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestRuleHits_FindsKnownExploitIssue(t *testing.T) {
	hits := RuleHits("settings.py", []byte("DEBUG = True\n"))
	if !has(hits, "EXPLOIT-DJANGO-DEBUG-001") {
		t.Fatalf("expected EXPLOIT-DJANGO-DEBUG-001 for DEBUG = True; got %v", hits)
	}
}

func TestRuleHits_PatchedExploitFileIsClean(t *testing.T) {
	hits := RuleHits("settings.py", []byte("DEBUG = False\n"))
	if has(hits, "EXPLOIT-DJANGO-DEBUG-001") {
		t.Fatalf("patched settings must not flag debug; got %v", hits)
	}
}

func TestRuleHits_FindsSupabaseIssueAndPatchClears(t *testing.T) {
	open := RuleHits("supabase/migrations/0001.sql", []byte("CREATE TABLE profiles (id int);\n"))
	if !has(open, "SUPABASE-RLS-001") {
		t.Fatalf("expected SUPABASE-RLS-001 for an open table; got %v", open)
	}
	patched := RuleHits("supabase/migrations/0001.sql",
		[]byte("CREATE TABLE profiles (id int);\nALTER TABLE profiles ENABLE ROW LEVEL SECURITY;"))
	if has(patched, "SUPABASE-RLS-001") {
		t.Fatalf("patched migration must be clean; got %v", patched)
	}
}

func TestRuleHits_LanguageGatingHonored(t *testing.T) {
	// A Python-only rule's trigger text in a Go file must not fire: the real
	// analyzers + Gate run, so language gating is preserved.
	hits := RuleHits("main.go", []byte("DEBUG = True\n"))
	if has(hits, "EXPLOIT-DJANGO-DEBUG-001") {
		t.Fatalf("a .go file must not get a Python rule; got %v", hits)
	}
}

func TestRuleHits_Deterministic(t *testing.T) {
	a := RuleHits("settings.py", []byte("DEBUG = True\n"))
	b := RuleHits("settings.py", []byte("DEBUG = True\n"))
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("non-deterministic: %v vs %v", a, b)
	}
}

func TestRuleHits_NoDiskWrites(t *testing.T) {
	// Marker 1: the synthetic overlay root is never materialized on disk.
	marker := string(filepath.Separator) + "trishul-memscan"
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Skipf("precondition: %s already exists (%v)", marker, err)
	}

	// Marker 2: scanning does not create any file in an observed empty dir.
	tmp := t.TempDir()
	before, _ := os.ReadDir(tmp)

	_ = RuleHits("settings.py", []byte("DEBUG = True\n"))
	_ = RuleHits("supabase/migrations/0001.sql", []byte("CREATE TABLE t (id int);"))

	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("in-memory scan must not create %s on disk", marker)
	}
	after, _ := os.ReadDir(tmp)
	if len(after) != len(before) {
		t.Errorf("in-memory scan wrote to disk: temp dir went from %d to %d entries", len(before), len(after))
	}
}
