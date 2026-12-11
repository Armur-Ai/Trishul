package utils

import (
	"strings"
	"testing"
)

func TestExtractIssueDetailsBaseFields(t *testing.T) {
	file, line, message, severity := extractIssueDetails("secret_detection", map[string]interface{}{
		"path":     "app.go",
		"line":     float64(12),
		"message":  "hardcoded key",
		"severity": "HIGH",
	})
	if file != "app.go" {
		t.Errorf("file = %q, want app.go", file)
	}
	if line != "12" {
		t.Errorf("line = %q, want 12", line)
	}
	if message != "hardcoded key" {
		t.Errorf("message = %q", message)
	}
	if severity != "HIGH" {
		t.Errorf("severity = %q, want HIGH", severity)
	}
}

func TestExtractIssueDetailsMissingFieldsUseNilSentinel(t *testing.T) {
	file, line, message, severity := extractIssueDetails("secret_detection", map[string]interface{}{})
	for name, got := range map[string]string{"file": file, "line": line, "message": message, "severity": severity} {
		if got != "<nil>" {
			t.Errorf("%s = %q, want <nil> sentinel", name, got)
		}
	}
}

func TestExtractIssueDetailsSecurityCWEString(t *testing.T) {
	_, _, message, _ := extractIssueDetails("security_issues", map[string]interface{}{
		"message": "SQL injection",
		"cwe":     "CWE-89",
	})
	if !strings.HasPrefix(message, "CWE: CWE-89 - ") {
		t.Errorf("message = %q, want CWE prefix", message)
	}
}

func TestExtractIssueDetailsSecurityCWEArray(t *testing.T) {
	_, _, message, _ := extractIssueDetails("security_issues", map[string]interface{}{
		"message": "XSS",
		"cwe":     []interface{}{"CWE-79", "CWE-80"},
	})
	if !strings.HasPrefix(message, "CWE: CWE-79 - ") {
		t.Errorf("message = %q, want first CWE from array", message)
	}
}

func TestExtractIssueDetailsSecurityCWENonStringIgnored(t *testing.T) {
	_, _, message, _ := extractIssueDetails("security_issues", map[string]interface{}{
		"message": "issue",
		"cwe":     float64(89), // not a string or []interface{} of strings
	})
	if strings.Contains(message, "CWE:") {
		t.Errorf("non-string CWE should be ignored, got %q", message)
	}
}

func TestExtractIssueDetailsDeadCode(t *testing.T) {
	file, _, _, severity := extractIssueDetails("dead_code", map[string]interface{}{
		"file": "dead.go",
	})
	if file != "dead.go" {
		t.Errorf("file = %q, want dead.go", file)
	}
	if severity != "INFO" {
		t.Errorf("severity = %q, want INFO", severity)
	}
}

func TestExtractIssueDetailsDuplicateCode(t *testing.T) {
	file, _, message, severity := extractIssueDetails("duplicate_code", map[string]interface{}{
		"first_file":           "a.go",
		"second_file":          "b.go",
		"start_in_second_file": float64(10),
		"end_in_second_file":   float64(20),
	})
	if file != "a.go" {
		t.Errorf("file = %q, want a.go", file)
	}
	if !strings.Contains(message, "b.go") || !strings.Contains(message, "10-20") {
		t.Errorf("message = %q, want duplication detail", message)
	}
	if severity != "INFO" {
		t.Errorf("severity = %q, want INFO", severity)
	}
}

func TestExtractIssueDetailsInfraAndSCALineNA(t *testing.T) {
	_, line, _, _ := extractIssueDetails("infra_security", map[string]interface{}{"path": "main.tf"})
	if line != "N/A" {
		t.Errorf("infra line = %q, want N/A", line)
	}
	_, scaLine, scaMsg, _ := extractIssueDetails("sca", map[string]interface{}{
		"package": "lodash", "version": "4.0.0", "message": "proto pollution",
	})
	if scaLine != "N/A" {
		t.Errorf("sca line = %q, want N/A", scaLine)
	}
	if !strings.Contains(scaMsg, "lodash") || !strings.Contains(scaMsg, "4.0.0") {
		t.Errorf("sca message = %q, want package detail", scaMsg)
	}
}

func TestExtractIssueDetailsComplexFunctions(t *testing.T) {
	_, _, message, severity := extractIssueDetails("complex_functions", map[string]interface{}{
		"complexity": float64(25),
	})
	if !strings.Contains(message, "25") {
		t.Errorf("message = %q, want complexity value", message)
	}
	if severity != "COMPLEX" {
		t.Errorf("severity = %q, want COMPLEX", severity)
	}
	// Missing complexity falls back to a generic message.
	_, _, msg2, _ := extractIssueDetails("complex_functions", map[string]interface{}{})
	if msg2 != "High cyclomatic complexity" {
		t.Errorf("fallback message = %q", msg2)
	}
}

func TestExtractIssueDetailsUnknownCategory(t *testing.T) {
	_, _, _, severity := extractIssueDetails("something_else", map[string]interface{}{})
	if severity != "UNKNOWN" {
		t.Errorf("severity = %q, want UNKNOWN", severity)
	}
}

func TestLoadHistoryMissingIsEmpty(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	h, err := LoadHistory()
	if err != nil {
		t.Fatalf("LoadHistory: %v", err)
	}
	if len(h) != 0 {
		t.Errorf("expected empty history, got %v", h)
	}
}

func TestSaveAndLoadHistoryRoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := SaveToHistory("task-a"); err != nil {
		t.Fatalf("SaveToHistory: %v", err)
	}
	if err := SaveToHistory("task-b"); err != nil {
		t.Fatalf("SaveToHistory: %v", err)
	}
	h, err := LoadHistory()
	if err != nil {
		t.Fatalf("LoadHistory: %v", err)
	}
	if len(h) != 2 || h[0] != "task-a" || h[1] != "task-b" {
		t.Errorf("history = %v, want [task-a task-b] in order", h)
	}
}
