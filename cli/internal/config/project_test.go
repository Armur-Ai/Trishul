package config

import (
	"os"
	"path/filepath"
	"testing"
)

const canonicalYML = `scan:
  depth: deep
  language: go
  severity-threshold: high
  fail-on-findings: true
exclude:
  - vendor/
tools:
  enabled: [gosec, semgrep]
  disabled: [trivy]
  timeout: 300
output:
  format: sarif
  save-to: out.sarif
`

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestLoadProjectConfigCanonical(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".trishul.yml", canonicalYML)

	cfg, err := LoadProjectConfig(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Scan.Depth != "deep" || cfg.Scan.Language != "go" {
		t.Errorf("scan fields wrong: %+v", cfg.Scan)
	}
	if !cfg.Scan.FailOnFindings {
		t.Error("fail-on-findings should be true")
	}
	if len(cfg.Tools.Enabled) != 2 || cfg.Tools.Timeout != 300 {
		t.Errorf("tools wrong: %+v", cfg.Tools)
	}
	if cfg.Output.Format != "sarif" {
		t.Errorf("output format = %q, want sarif", cfg.Output.Format)
	}
	if len(cfg.Exclude) != 1 || cfg.Exclude[0] != "vendor/" {
		t.Errorf("exclude wrong: %+v", cfg.Exclude)
	}
}

func TestLoadProjectConfigLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".vibescan.yml", "scan:\n  depth: shallow\n")

	cfg, err := LoadProjectConfig(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Scan.Depth != "shallow" {
		t.Errorf("depth = %q, want shallow (from legacy file)", cfg.Scan.Depth)
	}
}

func TestLoadProjectConfigCanonicalWinsOverLegacy(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".trishul.yml", "scan:\n  depth: deep\n")
	writeFile(t, dir, ".vibescan.yml", "scan:\n  depth: shallow\n")

	cfg, err := LoadProjectConfig(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Scan.Depth != "deep" {
		t.Errorf("canonical config should win: depth = %q, want deep", cfg.Scan.Depth)
	}
}

func TestLoadProjectConfigNotFound(t *testing.T) {
	if _, err := LoadProjectConfig(t.TempDir()); err == nil {
		t.Error("expected not-found error when no config present")
	}
}

func TestLoadProjectConfigInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".trishul.yml", "scan: [this is: not valid")
	if _, err := LoadProjectConfig(dir); err == nil {
		t.Error("expected error for malformed YAML")
	}
}
