package internal

import (
	"testing"
)

func TestParseSwiftLintOutput_SeverityMapping(t *testing.T) {
	raw := []byte(`[
		{"file":"/repo/A.swift","line":12,"severity":"Error","reason":"force cast","rule_id":"force_cast"},
		{"file":"/repo/B.swift","line":3,"severity":"Warning","reason":"line length","rule_id":"line_length"},
		{"file":"/repo/C.swift","line":7,"reason":"no severity field","rule_id":"custom"}
	]`)

	out, err := parseSwiftLintOutput(raw)
	if err != nil {
		t.Fatalf("parseSwiftLintOutput: %v", err)
	}
	findings, ok := out["security_issues"].([]interface{})
	if !ok {
		t.Fatalf("expected security_issues slice, got %T", out["security_issues"])
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(findings))
	}

	first := findings[0].(map[string]interface{})
	if first["severity"] != "HIGH" {
		t.Errorf("Error should map to HIGH, got %v", first["severity"])
	}
	if first["rule_id"] != "force_cast" {
		t.Errorf("unexpected rule_id: %v", first["rule_id"])
	}

	second := findings[1].(map[string]interface{})
	if second["severity"] != "MEDIUM" {
		t.Errorf("Warning should map to MEDIUM, got %v", second["severity"])
	}

	// Missing severity defaults to MEDIUM.
	third := findings[2].(map[string]interface{})
	if third["severity"] != "MEDIUM" {
		t.Errorf("missing severity should default to MEDIUM, got %v", third["severity"])
	}
}

func TestParseSwiftLintOutput_InvalidJSON(t *testing.T) {
	out, err := parseSwiftLintOutput([]byte("not json"))
	if err != nil {
		t.Fatalf("expected nil error on invalid JSON, got %v", err)
	}
	findings, ok := out["security_issues"].([]interface{})
	if !ok {
		t.Fatalf("expected security_issues slice, got %T", out["security_issues"])
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for invalid JSON, got %d", len(findings))
	}
}
