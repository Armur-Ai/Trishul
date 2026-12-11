package internal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsSourceFile(t *testing.T) {
	sourced := []string{"a.go", "b.py", "c.js", "d.ts", "e.java", "f.rb", "g.env", "h.yaml", "i.toml"}
	for _, p := range sourced {
		if !isSourceFile(p) {
			t.Errorf("expected %q to be a source file", p)
		}
	}
	nonsource := []string{"README.md", "image.png", "archive.tar.gz", "Makefile", "data.csv"}
	for _, p := range nonsource {
		if isSourceFile(p) {
			t.Errorf("expected %q to NOT be a source file", p)
		}
	}
}

func TestIsTestPath(t *testing.T) {
	cases := map[string]bool{
		"internal/foo_test.go": true,
		"spec/login_spec.rb":   true,
		"mocks/db.go":          true,
		"fixtures/sample.json": true,
		"src/handler.go":       false,
		"cmd/server/main.go":   false,
	}
	for path, want := range cases {
		if got := isTestPath(path); got != want {
			t.Errorf("isTestPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestIsLikelyTestValue(t *testing.T) {
	trueCases := []string{
		"email := \"test@example.com\"",
		"ssn = \"000-00-0000\"",
		"token := \"dummy-value\"",
		"placeholder := \"xxx\"",
		"sample data here",
		"fake number",
	}
	for _, line := range trueCases {
		if !isLikelyTestValue(line) {
			t.Errorf("expected %q to be flagged as a likely test value", line)
		}
	}
	if isLikelyTestValue("realUser := \"alice@corp.internal\"") {
		t.Errorf("did not expect a plain production line to be a test value")
	}
}

func TestScanFileForPII_SkipsCommentsAndTestValues(t *testing.T) {
	dir := t.TempDir()
	content := `package main
// ssn := "123-45-6789" in a comment should be skipped
var realSSN = "223-45-6789"
var exampleSSN = "323-45-6789" // example value skipped
`
	abs := filepath.Join(dir, "secrets.go")
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	findings := scanFileForPII(abs, "secrets.go")
	if len(findings) != 1 {
		t.Fatalf("expected 1 PII finding (comment and example skipped), got %d: %+v", len(findings), findings)
	}
	f := findings[0].(map[string]interface{})
	if f["line"] != 3 {
		t.Errorf("expected finding on line 3, got %v", f["line"])
	}
	if f["severity"] != "CRITICAL" {
		t.Errorf("expected CRITICAL severity for SSN, got %v", f["severity"])
	}
	if f["cwe"] != "CWE-359" {
		t.Errorf("expected CWE-359, got %v", f["cwe"])
	}
}
