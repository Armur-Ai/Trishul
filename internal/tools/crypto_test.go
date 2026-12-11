package internal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunCryptoHealthCheck_DetectsWeakCrypto(t *testing.T) {
	dir := t.TempDir()
	src := `package main

import "crypto/md5"

func hash(b []byte) []byte {
	h := md5.New()
	// sha1.New() in a comment must be ignored
	return h.Sum(b)
}
`
	if err := os.WriteFile(filepath.Join(dir, "hash.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	out, err := RunCryptoHealthCheck(dir)
	if err != nil {
		t.Fatalf("RunCryptoHealthCheck: %v", err)
	}
	findings, ok := out["crypto_health"].([]interface{})
	if !ok {
		t.Fatalf("expected crypto_health slice, got %T", out["crypto_health"])
	}
	if len(findings) == 0 {
		t.Fatalf("expected at least one crypto finding")
	}

	var sawMD5 bool
	for _, f := range findings {
		m := f.(map[string]interface{})
		if m["cwe"] == "CWE-327" && m["severity"] == "HIGH" {
			sawMD5 = true
		}
		// The commented sha1.New() must not have produced a finding.
		if msg, _ := m["message"].(string); msg != "" && m["line"] == 7 {
			t.Errorf("commented line should not yield a finding: %+v", m)
		}
	}
	if !sawMD5 {
		t.Errorf("expected an MD5 (CWE-327) finding, got %+v", findings)
	}
}

func TestRunCryptoHealthCheck_SkipsTestFiles(t *testing.T) {
	dir := t.TempDir()
	// A *_test.go file path contains "test" and is skipped by isTestPath.
	src := "package main\nfunc x() { _ = md5.New() }\n"
	if err := os.WriteFile(filepath.Join(dir, "hash_test.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	out, err := RunCryptoHealthCheck(dir)
	if err != nil {
		t.Fatalf("RunCryptoHealthCheck: %v", err)
	}
	findings := out["crypto_health"].([]interface{})
	if len(findings) != 0 {
		t.Errorf("expected test files to be skipped, got %d findings", len(findings))
	}
}
