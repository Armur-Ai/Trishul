package prgate

import (
	"strings"
	"testing"
)

func TestCell_SanitizesAndTruncates(t *testing.T) {
	// Pipes, angle brackets, backticks and newlines must be neutralized so the
	// text stays inside a single markdown table cell.
	got := cell("a|b\nc <x> `d` [e]", 220)
	for _, bad := range []string{"<x>", "`d`"} {
		if strings.Contains(got, bad) {
			t.Errorf("cell did not sanitize %q: %q", bad, got)
		}
	}
	// Every pipe must be backslash-escaped (no raw "|" preceded by a non-backslash).
	if strings.Contains(strings.ReplaceAll(got, "\\|", ""), "|") {
		t.Errorf("cell left a raw pipe: %q", got)
	}
	if !strings.Contains(got, "\\|") || !strings.Contains(got, "&lt;") || !strings.Contains(got, "&gt;") {
		t.Errorf("expected escaped pipe/angle brackets: %q", got)
	}
	if strings.ContainsAny(got, "\n\r") {
		t.Errorf("cell must not contain newlines: %q", got)
	}

	// Truncation adds an ellipsis and respects the rune budget.
	long := strings.Repeat("x", 300)
	tr := cell(long, 50)
	if r := []rune(tr); len(r) != 50 {
		t.Errorf("expected truncation to 50 runes, got %d", len(r))
	}
	if !strings.HasSuffix(tr, "…") {
		t.Errorf("expected ellipsis suffix, got %q", tr)
	}
}

func TestEscapePath(t *testing.T) {
	got := escapePath("src/my dir/a+b.go")
	if got != "src/my%20dir/a+b.go" {
		t.Errorf("unexpected escaped path: %q", got)
	}
	// Slashes are preserved as segment separators.
	if strings.Count(got, "/") != 2 {
		t.Errorf("expected path separators preserved: %q", got)
	}
}

func TestReportTitle(t *testing.T) {
	// PR mode, no new findings.
	if got := (&Report{Mode: "pr"}).Title(); got != "No new issues" {
		t.Errorf("unexpected empty PR title: %q", got)
	}
	// Full mode, no findings.
	if got := (&Report{Mode: "full"}).Title(); got != "No issues found" {
		t.Errorf("unexpected empty full title: %q", got)
	}
	// PR mode with one new finding uses singular "issue" and "new".
	r := &Report{Mode: "pr", New: []Finding{{Severity: "high"}}}
	title := r.Title()
	if !strings.Contains(title, "1 new issue in this PR") {
		t.Errorf("unexpected single-finding title: %q", title)
	}
	// Plural for multiple.
	r2 := &Report{Mode: "pr", New: []Finding{{Severity: "high"}, {Severity: "low"}}}
	if !strings.Contains(r2.Title(), "2 new issues") {
		t.Errorf("expected pluralized title: %q", r2.Title())
	}
}
