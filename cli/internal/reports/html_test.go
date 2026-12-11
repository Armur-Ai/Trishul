package reports

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func sampleResults() map[string]interface{} {
	return map[string]interface{}{
		"security_issues": []interface{}{
			map[string]interface{}{"message": "SQLi", "path": "db.go", "line": float64(10), "severity": "HIGH", "cwe": "CWE-89"},
		},
		"infra_security": []interface{}{
			map[string]interface{}{
				"cwe": "CWE-16",
				"files": []interface{}{
					map[string]interface{}{
						"path": "main.tf",
						"issues": []interface{}{
							map[string]interface{}{"message": "open sg", "line": float64(3), "severity": "medium"},
						},
					},
				},
			},
		},
		"not_a_slice": "ignored",
	}
}

func TestCsvEscape(t *testing.T) {
	cases := map[string]string{
		"plain":       "plain",
		"a,b":         `"a,b"`,
		"line\nbreak": "\"line\nbreak\"",
		`has "quote"`: `"has ""quote"""`,
	}
	for in, want := range cases {
		if got := csvEscape(in); got != want {
			t.Errorf("csvEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStr(t *testing.T) {
	m := map[string]interface{}{
		"s":   "text",
		"f":   float64(42),
		"n":   json.Number("7"),
		"nil": nil,
		"b":   true,
	}
	if str(m, "s") != "text" {
		t.Error("string value")
	}
	if str(m, "f") != "42" {
		t.Error("float64 should render as integer")
	}
	if str(m, "n") != "7" {
		t.Error("json.Number")
	}
	if str(m, "nil") != "" {
		t.Error("nil value should be empty")
	}
	if str(m, "absent") != "" {
		t.Error("absent key should be empty")
	}
	if str(m, "b") != "true" {
		t.Error("default stringification")
	}
}

func TestCountFindings(t *testing.T) {
	counts := countFindings(sampleResults())
	if counts["HIGH"] != 1 {
		t.Errorf("HIGH = %d, want 1", counts["HIGH"])
	}
	if counts["MEDIUM"] != 1 {
		t.Errorf("MEDIUM = %d (nested), want 1", counts["MEDIUM"])
	}
	if counts["CRITICAL"] != 0 {
		t.Errorf("CRITICAL = %d, want 0", counts["CRITICAL"])
	}
}

func TestFlattenFindings(t *testing.T) {
	flat := flattenFindings(sampleResults())
	if len(flat) != 2 {
		t.Fatalf("expected 2 flattened findings (1 direct + 1 nested), got %d", len(flat))
	}
	var sawDirect, sawNested bool
	for _, f := range flat {
		if f["file"] == "db.go" && f["cwe"] == "CWE-89" && f["line"] == "10" {
			sawDirect = true
		}
		if f["file"] == "main.tf" && f["cwe"] == "CWE-16" && f["severity"] == "medium" {
			sawNested = true // nested inherits the parent issue's CWE
		}
	}
	if !sawDirect {
		t.Error("direct finding not flattened correctly")
	}
	if !sawNested {
		t.Error("nested finding not flattened correctly (should inherit parent CWE)")
	}
}

func TestGenerateCSV(t *testing.T) {
	out := t.TempDir() + "/report.csv"
	path, err := GenerateCSV("task-1", sampleResults(), out)
	if err != nil {
		t.Fatalf("GenerateCSV: %v", err)
	}
	if path != out {
		t.Errorf("path = %q, want %q", path, out)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read csv: %v", err)
	}
	content := string(data)
	if !strings.HasPrefix(content, "ID,Category,File,Line,Severity,CWE,Message\n") {
		t.Error("CSV missing header")
	}
	if !strings.Contains(content, "CWE-89") || !strings.Contains(content, "db.go") {
		t.Error("CSV missing direct finding data")
	}
	// Two data rows for two findings.
	if n := strings.Count(strings.TrimRight(content, "\n"), "\n"); n != 2 {
		t.Errorf("expected 2 data rows (3 lines total), got %d newlines after header", n)
	}
}

func TestGenerateHTML(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := GenerateHTML("task-xyz", sampleResults())
	if err != nil {
		t.Fatalf("GenerateHTML: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read html: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "<!DOCTYPE html>") {
		t.Error("not an HTML document")
	}
	if !strings.Contains(content, "task-xyz") {
		t.Error("HTML missing task id")
	}
	if !strings.Contains(content, "SQLi") {
		t.Error("HTML missing finding message")
	}
}

func TestGenerateHTMLEscapesContent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	results := map[string]interface{}{
		"security_issues": []interface{}{
			map[string]interface{}{"message": "<script>alert(1)</script>", "path": "x.go", "severity": "HIGH"},
		},
	}
	path, err := GenerateHTML("t", results)
	if err != nil {
		t.Fatalf("GenerateHTML: %v", err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "<script>alert(1)</script>") {
		t.Error("message was not HTML-escaped (XSS risk in report)")
	}
	if !strings.Contains(string(data), "&lt;script&gt;") {
		t.Error("expected escaped message in HTML output")
	}
}
