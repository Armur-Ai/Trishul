package agenthook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeSessionID(t *testing.T) {
	cases := map[string]string{
		"abc-123_X":   "abc-123_X",
		"":            "default",
		"  ":          "default",
		"a/b\\c":      "a_b_c",
		"../../etc":   "______etc",
		"weird name!": "weird_name_",
	}
	for in, want := range cases {
		if got := sanitizeSessionID(in); got != want {
			t.Errorf("sanitizeSessionID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSessionPath(t *testing.T) {
	p := sessionPath("/tmp/root", "my/session")
	if p != filepath.Join("/tmp/root", "my_session.json") {
		t.Errorf("unexpected session path: %q", p)
	}
	// A path-traversal id must not escape the root directory.
	esc := sessionPath("/tmp/root", "../../evil")
	if strings.Contains(esc, "..") {
		t.Errorf("sanitized session path must not contain '..': %q", esc)
	}
}

func TestSessionSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := sessionPath(dir, "sess1")

	s := newSession()
	s.Edits = 3
	s.Blocked = 1
	s.setFile("a.go", []Finding{{RuleID: "R", Path: "a.go", Message: "m"}})
	s.Reports["fp1"] = 2
	s.save(path)

	loaded := loadSession(path)
	if loaded.Edits != 3 || loaded.Blocked != 1 {
		t.Errorf("tally not persisted: edits=%d blocked=%d", loaded.Edits, loaded.Blocked)
	}
	if loaded.Reports["fp1"] != 2 {
		t.Errorf("reports not persisted: %v", loaded.Reports)
	}

	base := loaded.baseline("a.go")
	fp := (Finding{RuleID: "R", Path: "a.go", Message: "m"}).fingerprint()
	if !base[fp] {
		t.Errorf("expected baseline to contain fingerprint %q, got %v", fp, base)
	}
	if len(loaded.baseline("unknown.go")) != 0 {
		t.Errorf("baseline for unseen file should be empty")
	}
}

func TestLoadSession_MissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()

	// Missing file -> fresh session with initialized maps.
	s := loadSession(filepath.Join(dir, "none.json"))
	if s.Files == nil || s.Reports == nil {
		t.Errorf("expected initialized maps for missing session")
	}

	// Corrupt file -> clean session, never a panic.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := loadSession(bad)
	if s2.Files == nil || s2.Edits != 0 {
		t.Errorf("corrupt session should load clean, got %+v", s2)
	}
}
