package internal

import (
	"strings"
	"testing"
)

func TestGenerateSecurityTests_CWEDispatch(t *testing.T) {
	findings := []map[string]string{
		{"cwe": "CWE-89", "file": "db.go", "message": "sql concat"},
		{"cwe": "CWE-79", "file": "view.go", "message": "unescaped output"},
		{"cwe": "CWE-78", "file": "shell.go", "message": "exec user input"},
		{"cwe": "CWE-22", "file": "fs.go", "message": "path join"},
		{"cwe": "CWE-999", "file": "x.go", "message": "unknown"}, // no generator -> skipped
	}

	tests := GenerateSecurityTests(findings, "go")
	if len(tests) != 4 {
		t.Fatalf("expected 4 generated tests (unknown CWE skipped), got %d", len(tests))
	}

	byName := map[string]SecurityTest{}
	for _, tt := range tests {
		byName[tt.TestName] = tt
	}
	for _, want := range []string{
		"TestSQLInjectionPrevention",
		"TestXSSPrevention",
		"TestCommandInjectionPrevention",
		"TestPathTraversalPrevention",
	} {
		if _, ok := byName[want]; !ok {
			t.Errorf("expected generated test %q", want)
		}
	}
}

func TestGenerateTestForCWE_UnsupportedLanguageReturnsNil(t *testing.T) {
	// XSS only has a Go generator; python should yield nil and be dropped.
	if got := generateTestForCWE("CWE-79", "py", "view.py", "xss"); got != nil {
		t.Errorf("expected nil for unsupported XSS language, got %+v", got)
	}
	// Unknown CWE always returns nil.
	if got := generateTestForCWE("CWE-000", "go", "a.go", "m"); got != nil {
		t.Errorf("expected nil for unknown CWE, got %+v", got)
	}
}

func TestGenerateSQLiTest_LanguageVariants(t *testing.T) {
	goTest := generateTestForCWE("CWE-89", "go", "users.go", "concat")
	if goTest == nil || goTest.Language != "go" {
		t.Fatalf("expected go SQLi test, got %+v", goTest)
	}
	if !strings.Contains(goTest.TestCode, "func TestSQLInjectionPrevention(t *testing.T)") {
		t.Errorf("go SQLi test missing expected signature: %s", goTest.TestCode)
	}
	if !strings.Contains(goTest.TestCode, "users.go") {
		t.Errorf("expected file name substituted into go SQLi test")
	}

	pyTest := generateTestForCWE("CWE-89", "py", "users.py", "concat")
	if pyTest == nil || pyTest.Language != "python" {
		t.Fatalf("expected python SQLi test, got %+v", pyTest)
	}
	if !strings.Contains(pyTest.TestCode, "def test_sql_injection_prevention():") {
		t.Errorf("python SQLi test missing expected signature: %s", pyTest.TestCode)
	}

	// Unsupported language for SQLi yields nil.
	if got := generateTestForCWE("CWE-89", "rust", "a.rs", "m"); got != nil {
		t.Errorf("expected nil SQLi test for unsupported language, got %+v", got)
	}
}

func TestRenderTemplate(t *testing.T) {
	out := renderTemplate("file={{.File}} msg={{.Message}}", map[string]string{
		"File":    "x.go",
		"Message": "boom",
	})
	if out != "file=x.go msg=boom" {
		t.Errorf("unexpected render output: %q", out)
	}
}

func TestRenderTemplate_InvalidTemplateFallsBackToInput(t *testing.T) {
	raw := "unterminated {{.File"
	if got := renderTemplate(raw, map[string]string{"File": "x"}); got != raw {
		t.Errorf("expected raw template returned on parse error, got %q", got)
	}
}
