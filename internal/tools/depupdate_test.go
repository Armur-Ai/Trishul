package internal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClassifyUpdate(t *testing.T) {
	cases := []struct {
		name    string
		current string
		latest  string
		want    string
	}{
		{"major bump", "1.2.3", "2.0.0", "major"},
		{"major bump with v prefix", "v1.0.0", "v3.1.0", "major"},
		{"minor bump", "1.2.3", "1.5.0", "minor"},
		{"patch bump", "1.2.3", "1.2.9", "patch"},
		{"identical versions are patch", "1.2.3", "1.2.3", "patch"},
		{"v prefix is stripped before compare", "v1.2.3", "1.2.3", "patch"},
		{"double-digit minor compares as string segment", "1.2.0", "1.10.0", "minor"},
		{"missing patch segment falls through to patch", "1.2", "1.2", "patch"},
		{"single segment differing is major", "1", "2", "major"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyUpdate(tc.current, tc.latest); got != tc.want {
				t.Errorf("classifyUpdate(%q, %q) = %q, want %q", tc.current, tc.latest, got, tc.want)
			}
		})
	}
}

func TestFormatDepUpdates_SeverityMapping(t *testing.T) {
	updates := []DepUpdateResult{
		{Package: "patchpkg", Current: "1.0.0", Latest: "1.0.1", UpdateType: "patch", Ecosystem: "go"},
		{Package: "majorpkg", Current: "1.0.0", Latest: "2.0.0", UpdateType: "major", Ecosystem: "npm"},
		{Package: "vulnpkg", Current: "1.0.0", Latest: "1.0.1", UpdateType: "patch", Ecosystem: "pip", HasVulnerability: true},
	}

	out := FormatDepUpdates(updates)
	findings, ok := out["outdated_dependencies"].([]interface{})
	if !ok {
		t.Fatalf("expected outdated_dependencies slice, got %T", out["outdated_dependencies"])
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(findings))
	}

	patch := findings[0].(map[string]interface{})
	if patch["severity"] != "LOW" {
		t.Errorf("patch update: expected LOW, got %v", patch["severity"])
	}
	if patch["path"] != "patchpkg (go)" {
		t.Errorf("unexpected path: %v", patch["path"])
	}
	if patch["message"] != "Outdated: patchpkg@1.0.0 → 1.0.1 (patch update)" {
		t.Errorf("unexpected message: %v", patch["message"])
	}

	major := findings[1].(map[string]interface{})
	if major["severity"] != "MEDIUM" {
		t.Errorf("major update: expected MEDIUM, got %v", major["severity"])
	}

	// HasVulnerability must override the update-type severity, even for a patch.
	vuln := findings[2].(map[string]interface{})
	if vuln["severity"] != "HIGH" {
		t.Errorf("vulnerable update: expected HIGH, got %v", vuln["severity"])
	}
}

func TestFormatDepUpdates_Empty(t *testing.T) {
	out := FormatDepUpdates(nil)
	findings, ok := out["outdated_dependencies"].([]interface{})
	if !ok {
		t.Fatalf("expected outdated_dependencies slice, got %T", out["outdated_dependencies"])
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for no updates, got %d", len(findings))
	}
}

func TestFileExistsAt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if !fileExistsAt(dir, "go.mod") {
		t.Errorf("expected fileExistsAt to find go.mod")
	}
	if fileExistsAt(dir, "package.json") {
		t.Errorf("expected fileExistsAt to report missing package.json as absent")
	}
}
