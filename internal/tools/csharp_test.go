package internal

import (
	"encoding/json"
	"testing"
)

func TestParseSARIFOutput_LevelMapping(t *testing.T) {
	sarifJSON := `{
		"runs": [
			{
				"results": [
					{"level":"error","ruleId":"SCS0001","message":{"text":"sql injection"}},
					{"level":"warning","ruleId":"SCS0002","message":{"text":"weak hash"}},
					{"level":"note","ruleId":"SCS0003","message":{"text":"info"}},
					{"ruleId":"SCS0004","message":{"text":"no level"}}
				]
			}
		]
	}`
	var sarif map[string]interface{}
	if err := json.Unmarshal([]byte(sarifJSON), &sarif); err != nil {
		t.Fatalf("setup: %v", err)
	}

	out, err := parseSARIFOutput(sarif, "security-code-scan")
	if err != nil {
		t.Fatalf("parseSARIFOutput: %v", err)
	}
	findings, ok := out["security_issues"].([]interface{})
	if !ok {
		t.Fatalf("expected security_issues slice, got %T", out["security_issues"])
	}
	if len(findings) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(findings))
	}

	wantSeverity := []string{"HIGH", "MEDIUM", "LOW", "MEDIUM"}
	for i, want := range wantSeverity {
		f := findings[i].(map[string]interface{})
		if f["severity"] != want {
			t.Errorf("finding %d: expected severity %s, got %v", i, want, f["severity"])
		}
		if f["tool"] != "security-code-scan" {
			t.Errorf("finding %d: unexpected tool %v", i, f["tool"])
		}
	}

	first := findings[0].(map[string]interface{})
	if first["message"] != "sql injection" {
		t.Errorf("expected nested message text, got %v", first["message"])
	}
	if first["rule_id"] != "SCS0001" {
		t.Errorf("expected ruleId SCS0001, got %v", first["rule_id"])
	}
}

func TestParseSARIFOutput_NoRuns(t *testing.T) {
	out, err := parseSARIFOutput(map[string]interface{}{}, "t")
	if err != nil {
		t.Fatalf("parseSARIFOutput: %v", err)
	}
	findings := out["security_issues"].([]interface{})
	if len(findings) != 0 {
		t.Errorf("expected 0 findings when runs missing, got %d", len(findings))
	}
}

func TestParseGenericJSONFindings(t *testing.T) {
	raw := []byte(`[
		{"file":"A.cs","line":10,"severity":"HIGH","message":"issue one"},
		{"file":"B.cs","line":20,"severity":"LOW","message":"issue two"}
	]`)
	out, err := parseGenericJSONFindings(raw, "roslynator", "antipatterns_bugs")
	if err != nil {
		t.Fatalf("parseGenericJSONFindings: %v", err)
	}
	findings, ok := out["antipatterns_bugs"].([]interface{})
	if !ok {
		t.Fatalf("expected antipatterns_bugs slice, got %T", out["antipatterns_bugs"])
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	first := findings[0].(map[string]interface{})
	if first["path"] != "A.cs" || first["tool"] != "roslynator" {
		t.Errorf("unexpected finding fields: %+v", first)
	}
}

func TestParseGenericJSONFindings_InvalidJSON(t *testing.T) {
	out, err := parseGenericJSONFindings([]byte("{bad"), "roslynator", "antipatterns_bugs")
	if err != nil {
		t.Fatalf("expected nil error on invalid JSON, got %v", err)
	}
	findings := out["antipatterns_bugs"].([]interface{})
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for invalid JSON, got %d", len(findings))
	}
}
