package models

import "testing"

func TestConvertFromLegacyNestedFilesIssues(t *testing.T) {
	legacy := map[string]interface{}{
		"security_issues": []interface{}{
			map[string]interface{}{
				// Outer issue carries the shared cwe/tool; findings live under files->issues.
				"cwe":  "CWE-79",
				"tool": "semgrep",
				"files": []interface{}{
					map[string]interface{}{
						"path": "views.py",
						"issues": []interface{}{
							map[string]interface{}{
								"line":     float64(5),
								"rule_id":  "xss-1",
								"severity": "high",
								"message":  "reflected XSS",
							},
							map[string]interface{}{
								"line":     float64(9),
								"rule_id":  "xss-2",
								"severity": "medium",
								"message":  "stored XSS",
							},
						},
					},
				},
			},
		},
	}

	findings := ConvertFromLegacy(legacy)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings from nested structure, got %d", len(findings))
	}
	for _, f := range findings {
		if f.File != "views.py" {
			t.Errorf("file = %q, want views.py", f.File)
		}
		if f.CWE != "CWE-79" {
			t.Errorf("cwe = %q, want inherited CWE-79", f.CWE)
		}
		if f.Tool != "semgrep" {
			t.Errorf("tool = %q, want inherited semgrep", f.Tool)
		}
		if f.ID == "" {
			t.Error("expected computed finding ID")
		}
	}
	// Severity normalization (lowercase -> canonical).
	if findings[0].Severity != SeverityHigh {
		t.Errorf("first severity = %q, want HIGH", findings[0].Severity)
	}
}

func TestConvertFromLegacyIgnoresNonSliceCategory(t *testing.T) {
	findings := ConvertFromLegacy(map[string]interface{}{
		"security_issues": "not-a-slice",
		"other":           42,
	})
	if len(findings) != 0 {
		t.Errorf("expected no findings from malformed categories, got %d", len(findings))
	}
}

func TestConvertRoundTripPreservesCoreFields(t *testing.T) {
	orig := []Finding{
		{Tool: "gosec", Category: "security_issues", File: "a.go", Line: 7, Severity: SeverityHigh, Message: "issue", CWE: "CWE-89"},
	}
	legacy := ConvertToLegacy(orig)
	back := ConvertFromLegacy(legacy)
	if len(back) != 1 {
		t.Fatalf("round trip produced %d findings, want 1", len(back))
	}
	f := back[0]
	if f.File != "a.go" || f.CWE != "CWE-89" || f.Severity != SeverityHigh {
		t.Errorf("round-trip lost fields: %+v", f)
	}
}
