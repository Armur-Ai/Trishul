package utils

import "testing"

// sampleSecurityIssues builds a task-result map in the nested
// security_issues -> files -> issues shape the report generators expect.
func sampleSecurityIssues() map[string]interface{} {
	return map[string]interface{}{
		SECURITY_ISSUES: []interface{}{
			map[string]interface{}{
				"cwe": "CWE-89",
				"files": []interface{}{
					map[string]interface{}{
						"issues": []interface{}{
							map[string]interface{}{
								"path":          "db.go",
								"line":          float64(42),
								"column":        float64(5),
								"message":       "SQL injection",
								"confidence":    "high",
								"severity":      "HIGH",
								"bad_practice":  "string concatenation",
								"good_practice": "parameterized queries",
								"owasp":         []interface{}{"A03:2021"},
							},
						},
					},
				},
			},
		},
	}
}

func TestGenerateOwaspReport(t *testing.T) {
	report, err := GenerateOwaspReport(sampleSecurityIssues())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(report) != 1 {
		t.Fatalf("expected 1 report item, got %d", len(report))
	}
	item := report[0]
	if item.Owasp != "A03:2021" {
		t.Errorf("owasp = %q, want A03:2021", item.Owasp)
	}
	if item.File != "db.go" || item.Line != 42 || item.Column != 5 {
		t.Errorf("location fields wrong: %+v", item)
	}
	if item.Severity != "HIGH" || item.Confidence != "high" {
		t.Errorf("severity/confidence wrong: %+v", item)
	}
	if item.SuggestedRemediation == "" {
		t.Error("remediation should combine bad/good practice")
	}
}

func TestGenerateOwaspReportNotAMap(t *testing.T) {
	if _, err := GenerateOwaspReport("not a map"); err == nil {
		t.Error("expected error for non-map input")
	}
}

func TestGenerateOwaspReportMissingKey(t *testing.T) {
	if _, err := GenerateOwaspReport(map[string]interface{}{}); err == nil {
		t.Error("expected error when SECURITY_ISSUES key absent")
	}
}

func TestGenerateSANSReports(t *testing.T) {
	report, err := GenerateSANSReports(sampleSecurityIssues())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(report) != 1 {
		t.Fatalf("expected 1 report item, got %d", len(report))
	}
	item := report[0]
	if item.CWE != "CWE-89" {
		t.Errorf("cwe = %q, want CWE-89", item.CWE)
	}
	if item.File != "db.go" || item.Line != 42 {
		t.Errorf("location fields wrong: %+v", item)
	}
}

func TestGenerateSANSReportsNotAMap(t *testing.T) {
	if _, err := GenerateSANSReports(42); err == nil {
		t.Error("expected error for non-map input")
	}
}

func TestReportGettersTypeSafety(t *testing.T) {
	m := map[string]interface{}{
		"s":        "value",
		"n":        float64(7),
		"wrong":    true,
		"n_as_int": 7, // not float64, so getInt returns 0
	}
	if getString(m, "s") != "value" {
		t.Error("getString failed on string")
	}
	if getString(m, "wrong") != "" {
		t.Error("getString should return empty for non-string")
	}
	if getString(m, "absent") != "" {
		t.Error("getString should return empty for absent key")
	}
	if getInt(m, "n") != 7 {
		t.Error("getInt failed on float64")
	}
	if getInt(m, "n_as_int") != 0 {
		t.Error("getInt should return 0 for non-float64 numeric (JSON decodes to float64)")
	}
	if getInt(m, "absent") != 0 {
		t.Error("getInt should return 0 for absent key")
	}
}
