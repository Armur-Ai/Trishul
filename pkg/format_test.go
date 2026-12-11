package utils

import "testing"

func TestReformatComplexFunctions(t *testing.T) {
	results := map[string]interface{}{
		COMPLEX_FUNCTIONS: []interface{}{
			map[string]interface{}{"path": "a.go", "message": "too complex"},
			map[string]interface{}{"path": "a.go", "message": "nested"},
			map[string]interface{}{"path": "b.go", "message": "long"},
		},
	}
	out := ReformatComplexFunctions(results)
	if len(out) != 2 {
		t.Fatalf("expected 2 path groups, got %d", len(out))
	}
}

func TestReformatComplexFunctionsMissingKey(t *testing.T) {
	if out := ReformatComplexFunctions(map[string]interface{}{}); out != nil {
		t.Errorf("expected nil for missing key, got %v", out)
	}
}

func TestReformatSCAIssues(t *testing.T) {
	results := map[string]interface{}{
		SCA: []interface{}{
			map[string]interface{}{"path": "go.mod", "message": "CVE-1"},
			map[string]interface{}{"path": "go.mod", "message": "CVE-2"},
		},
	}
	out := ReformatSCAIssues(results)
	if len(out) != 1 {
		t.Fatalf("expected 1 path group, got %d", len(out))
	}
}

func TestReformatInfraSecurity(t *testing.T) {
	results := map[string]interface{}{
		INFRA_SECURITY: []interface{}{
			map[string]interface{}{"message": "open port", "path": "main.tf"},
			map[string]interface{}{"message": "open port", "path": "net.tf"},
		},
	}
	out := ReformatInfraSecurity(results)
	if len(out) != 1 {
		t.Fatalf("expected 1 message group, got %d", len(out))
	}
}

func TestReformatAntipatternsBugs(t *testing.T) {
	results := map[string]interface{}{
		ANTIPATTERNS_BUGS: []interface{}{
			map[string]interface{}{"message": "ignored error", "path": "a.go"},
			map[string]interface{}{"path": "b.go"}, // no message -> UNKNOWN bucket
		},
	}
	out := ReformatAntipatternsBugs(results)
	if len(out) != 2 {
		t.Fatalf("expected 2 message groups, got %d", len(out))
	}
}

// The reformatters must never panic on malformed or missing input; they are
// fed tool output that is not always well-formed. Each case previously
// panicked on an unchecked type assertion.
func TestReformattersMalformedInputDoesNotPanic(t *testing.T) {
	malformed := []map[string]interface{}{
		{COMPLEX_FUNCTIONS: []interface{}{"not-a-map", 42}},
		{COMPLEX_FUNCTIONS: "not-a-slice"},
		{DOCKSTRING_ABSENT: []interface{}{map[string]interface{}{}}}, // no "path"
		{DOCKSTRING_ABSENT: 123},
		{INFRA_SECURITY: []interface{}{map[string]interface{}{}}}, // no "message"
		{INFRA_SECURITY: "oops"},
		{ANTIPATTERNS_BUGS: []interface{}{map[string]interface{}{}}}, // no "path"
		{ANTIPATTERNS_BUGS: nil},
		{SCA: []interface{}{"bad"}},
		{SCA: map[string]interface{}{}},
		{}, // entirely empty
	}
	for i, m := range malformed {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("case %d panicked: %v", i, r)
				}
			}()
			ReformatComplexFunctions(m)
			ReformatDocstringIssues(m)
			ReformatInfraSecurity(m)
			ReformatAntipatternsBugs(m)
			ReformatSCAIssues(m)
			ReformatScanResults(m)
			ReformatAdvancedScanResults(m)
		}()
	}
}

func TestReformatVultureOutput(t *testing.T) {
	results := map[string]interface{}{}
	out := "app.py message:unused variable 'x' line:12\nbad line without separators\n"
	ReformatVultureOutput(out, results)
	dead, ok := results[DEAD_CODE].([]interface{})
	if !ok {
		t.Fatal("DEAD_CODE not initialized as slice")
	}
	if len(dead) != 1 {
		t.Fatalf("expected 1 parsed dead-code entry, got %d", len(dead))
	}
	entry := dead[0].(map[string]interface{})
	if entry["file"] != "app.py" {
		t.Errorf("file = %v, want app.py", entry["file"])
	}
	if entry["line"] != "12" {
		t.Errorf("line = %v, want 12", entry["line"])
	}
}

func TestReformatScanResultsShape(t *testing.T) {
	// A well-formed simple scan result keeps all four categories present.
	out := ReformatScanResults(map[string]interface{}{})
	for _, key := range []string{COMPLEX_FUNCTIONS, DOCKSTRING_ABSENT, ANTIPATTERNS_BUGS, SECURITY_ISSUES} {
		if _, ok := out[key]; !ok {
			t.Errorf("missing category %q in reformatted result", key)
		}
	}
}
