package prgate

import "testing"

func TestIsTestPath(t *testing.T) {
	testPaths := []string{
		"internal/foo/testdata/x.go",
		"src/tests/handler.js",
		"app/__tests__/a.ts",
		"spec/login_spec.rb",
		"pkg/thing_test.go",
		"web/button.test.tsx",
		"api/service.spec.ts",
		"py/test_login.py",
		"java/src/FooTest.java",
	}
	for _, p := range testPaths {
		if !IsTestPath(p) {
			t.Errorf("expected %q to be a test path", p)
		}
	}
	nonTest := []string{"cmd/server/main.go", "internal/handler.go", "src/index.ts", "lib/attestation.py"}
	for _, p := range nonTest {
		if IsTestPath(p) {
			t.Errorf("expected %q to NOT be a test path", p)
		}
	}
}

func TestAlwaysRelevant(t *testing.T) {
	relevant := []string{"CWE-798", "AGENT-EXEC-001", "SECRET-AWS-KEY"}
	for _, id := range relevant {
		if !alwaysRelevant(Finding{RuleID: id}) {
			t.Errorf("expected %q to be always-relevant", id)
		}
	}
	if alwaysRelevant(Finding{RuleID: "CWE-89"}) {
		t.Errorf("CWE-89 should not be always-relevant")
	}
}

func TestExcluded(t *testing.T) {
	cases := []struct {
		path     string
		patterns []string
		want     bool
	}{
		{"vendor/x/y.go", []string{"vendor/**"}, true},
		{"vendor", []string{"vendor/"}, true},          // bare dir path equals the trimmed prefix
		{"vendorlib/x.go", []string{"vendor/"}, false}, // sibling prefix must not match
		{"build/out.js", []string{"build/"}, true},
		{"src/gen.pb.go", []string{"**/*.pb.go"}, true},
		{"a/b/config.yaml", []string{"*.yaml"}, true}, // matches base name
		{"src/main.go", []string{"vendor/**", "*.yaml"}, false},
		{"src/main.go", []string{"./src/main.go"}, true}, // leading ./ trimmed
		{"x.go", nil, false},
	}
	for _, tc := range cases {
		if got := Excluded(tc.path, tc.patterns); got != tc.want {
			t.Errorf("Excluded(%q, %v) = %v, want %v", tc.path, tc.patterns, got, tc.want)
		}
	}
}

func TestFilter_DropsTestPathsButKeepsSecrets(t *testing.T) {
	root := t.TempDir() // no .trishul.yml -> no excludes
	fs := []Finding{
		{RuleID: "CWE-89", Path: "src/db.go", Line: 1},           // kept
		{RuleID: "CWE-89", Path: "src/db_test.go", Line: 2},      // dropped (test path)
		{RuleID: "SECRET-AWS", Path: "src/cfg_test.go", Line: 3}, // kept (always relevant)
		{RuleID: "AGENT-EXEC-1", Path: "testdata/x.go", Line: 4}, // kept (always relevant)
	}

	out := Filter(fs, root, FilterOptions{})
	if len(out) != 3 {
		t.Fatalf("expected 3 findings kept, got %d (%+v)", len(out), out)
	}
	for _, f := range out {
		if f.RuleID == "CWE-89" && f.Path == "src/db_test.go" {
			t.Errorf("test-path non-secret finding should have been dropped")
		}
	}

	// IncludeTests keeps everything.
	all := Filter(fs, root, FilterOptions{IncludeTests: true})
	if len(all) != 4 {
		t.Errorf("IncludeTests should keep all findings, got %d", len(all))
	}
}
