package agenthook

import "testing"

func TestRankSeverity(t *testing.T) {
	cases := map[string]int{
		"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
		"HIGH": 3, " Critical ": 4,
		"bogus": 2, "": 2, // unknown ranks as medium
	}
	for sev, want := range cases {
		if got := rank(sev); got != want {
			t.Errorf("rank(%q) = %d, want %d", sev, got, want)
		}
	}
}

func TestSortFindings_Order(t *testing.T) {
	fs := []Finding{
		{RuleID: "B", Severity: "low", Path: "z.go", Line: 5},
		{RuleID: "A", Severity: "critical", Path: "b.go", Line: 10},
		{RuleID: "A", Severity: "critical", Path: "a.go", Line: 3},
		{RuleID: "C", Severity: "critical", Path: "a.go", Line: 3},
	}
	sortFindings(fs)

	// critical first; within same severity, path asc, then line asc, then rule asc.
	if fs[0].Path != "a.go" || fs[0].RuleID != "A" {
		t.Errorf("expected a.go/A first, got %s/%s", fs[0].Path, fs[0].RuleID)
	}
	if fs[1].Path != "a.go" || fs[1].RuleID != "C" {
		t.Errorf("expected a.go/C second (rule tiebreak), got %s/%s", fs[1].Path, fs[1].RuleID)
	}
	if fs[2].Path != "b.go" {
		t.Errorf("expected b.go third, got %s", fs[2].Path)
	}
	if fs[3].Severity != "low" {
		t.Errorf("expected low severity last, got %s", fs[3].Severity)
	}
}

func TestFingerprint_ExplicitVsDerived(t *testing.T) {
	// An explicit fingerprint is returned verbatim.
	f := Finding{RuleID: "R", Path: "p.go", Message: "m", Fingerprint: "abc123"}
	if f.fingerprint() != "abc123" {
		t.Errorf("expected explicit fingerprint, got %s", f.fingerprint())
	}

	// A derived fingerprint is stable and line-insensitive.
	a := Finding{RuleID: "R", Path: "p.go", Message: "m", Line: 1}
	b := Finding{RuleID: "R", Path: "p.go", Message: "m", Line: 999}
	if a.fingerprint() != b.fingerprint() {
		t.Errorf("fingerprint must be line-insensitive: %s vs %s", a.fingerprint(), b.fingerprint())
	}
	c := Finding{RuleID: "R", Path: "p.go", Message: "different"}
	if a.fingerprint() == c.fingerprint() {
		t.Errorf("different message must change fingerprint")
	}
	if len(a.fingerprint()) != 16 {
		t.Errorf("expected 16-char derived fingerprint, got %d", len(a.fingerprint()))
	}
}

func TestFingerprintSet_Counts(t *testing.T) {
	fs := []Finding{
		{RuleID: "R", Path: "p.go", Message: "m", Line: 1},
		{RuleID: "R", Path: "p.go", Message: "m", Line: 50}, // same fingerprint (line-insensitive)
		{RuleID: "R", Path: "p.go", Message: "other"},
	}
	set := fingerprintSet(fs)
	if len(set) != 2 {
		t.Fatalf("expected 2 distinct fingerprints, got %d", len(set))
	}
	if set[fs[0].fingerprint()] != 2 {
		t.Errorf("expected count 2 for repeated fingerprint, got %d", set[fs[0].fingerprint()])
	}
}
