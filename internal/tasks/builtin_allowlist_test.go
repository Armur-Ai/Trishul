package tasks

import "testing"

// The built-in scan must never shell out to third-party tools: it runs on
// untrusted PR heads and promises a hermetic, dependency-free scan.
func TestBuiltinScanRunsOnlyInProcessAnalyzers(t *testing.T) {
	_, names := buildSimpleScanRunnersNamed(t.TempDir(), "")
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	for _, ext := range []string{"semgrep", "detect-secrets", "shellcheck", "bearer", "gixy", "tflint", "ansible-lint", "secretlint"} {
		if builtinTools[ext] {
			t.Errorf("%s shells out to an external binary but is allowed in the built-in scan", ext)
		}
	}
	for n := range builtinTools {
		if !seen[n] {
			t.Errorf("allowlisted analyzer %q is not in the simple-scan set (renamed?)", n)
		}
	}
}

func TestBuiltinScanReportsNoMissingToolErrors(t *testing.T) {
	_, scanErrs, err := RunBuiltinScan(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range scanErrs {
		t.Errorf("unexpected analyzer error in built-in scan: %v", e)
	}
}
