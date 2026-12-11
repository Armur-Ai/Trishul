package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunVersion_JSON(t *testing.T) {
	Version, Commit, Date = "1.2.3", "abcdef0", "2026-01-01"

	var out bytes.Buffer
	if err := runVersion(&out, true); err != nil {
		t.Fatalf("runVersion: %v", err)
	}

	var vi versionInfo
	line := strings.TrimSpace(out.String())
	if err := json.Unmarshal([]byte(line), &vi); err != nil {
		t.Fatalf("version JSON invalid: %v (%q)", err, line)
	}
	if vi.Version != "1.2.3" || vi.Commit != "abcdef0" || vi.Date != "2026-01-01" {
		t.Errorf("unexpected version info: %+v", vi)
	}
}

func TestRunVersion_PlainText(t *testing.T) {
	Version = "9.9.9"
	var out bytes.Buffer
	if err := runVersion(&out, false); err != nil {
		t.Fatalf("runVersion: %v", err)
	}
	if !strings.Contains(out.String(), "9.9.9") {
		t.Errorf("plain output missing version: %q", out.String())
	}
}
