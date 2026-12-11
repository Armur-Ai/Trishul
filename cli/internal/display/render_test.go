package display

import (
	"strings"
	"testing"
)

func TestSeverityCountsTotal(t *testing.T) {
	c := SeverityCounts{Critical: 1, High: 2, Medium: 3, Low: 4, Info: 5}
	if c.Total() != 15 {
		t.Errorf("Total = %d, want 15", c.Total())
	}
	if (SeverityCounts{}).Total() != 0 {
		t.Error("empty Total should be 0")
	}
}

func TestFormatCategoryName(t *testing.T) {
	cases := map[string]string{
		"security_issues":   "Security Issues",
		"dead_code":         "Dead Code",
		"sca":               "Sca",
		"complex_functions": "Complex Functions",
	}
	for in, want := range cases {
		if got := formatCategoryName(in); got != want {
			t.Errorf("formatCategoryName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMin(t *testing.T) {
	if min(3, 5) != 3 || min(5, 3) != 3 || min(4, 4) != 4 {
		t.Error("min returned wrong value")
	}
}

func TestSeverityBadgeLabels(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": "CRIT",
		"high":     "HIGH",
		"Medium":   "MED",
		"low":      "LOW",
		"anything": "INFO",
	}
	for sev, label := range cases {
		if !strings.Contains(severityBadge(sev), label) {
			t.Errorf("severityBadge(%q) should contain %q", sev, label)
		}
	}
}

func TestRenderFindingsTableEmpty(t *testing.T) {
	out := RenderFindingsTable(nil)
	if !strings.Contains(out, "No security findings") {
		t.Errorf("empty table should report no findings, got %q", out)
	}
}

func TestRenderFindingsTableWithFindings(t *testing.T) {
	out := RenderFindingsTable([]Finding{
		{Category: "security_issues", File: "db.go", Line: 10, Severity: "HIGH", Message: "SQL injection"},
		{Category: "security_issues", File: "x.go", Line: 2, Severity: "LOW", Message: "weak hash"},
	})
	if !strings.Contains(out, "Security Issues") {
		t.Error("table missing category header")
	}
	if !strings.Contains(out, "db.go") || !strings.Contains(out, "SQL injection") {
		t.Error("table missing finding content")
	}
}

func TestRenderSummaryCardClean(t *testing.T) {
	out := RenderSummaryCard(ScanMeta{Target: "repo", Language: "go", Mode: "simple"}, SeverityCounts{})
	if !strings.Contains(out, "No Issues Found") {
		t.Errorf("clean summary should say no issues, got %q", out)
	}
	if !strings.Contains(out, "repo") {
		t.Error("summary missing target")
	}
}

func TestRenderSummaryCardWithFindings(t *testing.T) {
	out := RenderSummaryCard(
		ScanMeta{Target: "repo", Language: "go", Mode: "advanced", ToolsOK: 3, ToolsFailed: 1, TaskID: "abc"},
		SeverityCounts{Critical: 1, High: 2},
	)
	if !strings.Contains(out, "Total: 3 findings") {
		t.Errorf("summary missing total, got %q", out)
	}
	if !strings.Contains(out, "abc") {
		t.Error("summary missing task id")
	}
}

func TestRenderToolErrors(t *testing.T) {
	if RenderToolErrors(nil) != "" {
		t.Error("no errors should render empty string")
	}
	out := RenderToolErrors([]map[string]string{
		{"tool": "gosec", "message": "not installed"},
	})
	if !strings.Contains(out, "gosec") || !strings.Contains(out, "not installed") {
		t.Errorf("tool errors missing content, got %q", out)
	}
}
