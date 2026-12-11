package internal

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustSpec(t *testing.T, s string) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("setup spec: %v", err)
	}
	return m
}

func TestCheckOpenAPIJSON_MissingSecuritySchemes(t *testing.T) {
	spec := mustSpec(t, `{"components": {"schemas": {}}}`)
	out, _ := checkOpenAPIJSON(spec, "/spec.json")
	findings := out["api_security"].([]interface{})
	found := false
	for _, f := range findings {
		m := f.(map[string]interface{})
		if m["cwe"] == "CWE-306" && strings.Contains(m["message"].(string), "No securitySchemes") {
			found = true
			if m["severity"] != "HIGH" {
				t.Errorf("expected HIGH severity, got %v", m["severity"])
			}
		}
	}
	if !found {
		t.Errorf("expected a missing-securitySchemes finding, got %+v", findings)
	}
}

func TestCheckOpenAPIJSON_HTTPServer(t *testing.T) {
	spec := mustSpec(t, `{
		"servers": [
			{"url": "http://api.example.com"},
			{"url": "https://secure.example.com"},
			{"url": "http://localhost:8080"}
		]
	}`)
	out, _ := checkOpenAPIJSON(spec, "/spec.json")
	findings := out["api_security"].([]interface{})
	httpCount := 0
	for _, f := range findings {
		m := f.(map[string]interface{})
		if m["cwe"] == "CWE-319" {
			httpCount++
		}
	}
	// Only the non-localhost http:// server should be flagged.
	if httpCount != 1 {
		t.Errorf("expected 1 HTTP-server finding, got %d (%+v)", httpCount, findings)
	}
}

func TestCheckOpenAPIJSON_PathMissingSecurity(t *testing.T) {
	spec := mustSpec(t, `{
		"paths": {
			"/users": {"get": {"responses": {}}}
		}
	}`)
	out, _ := checkOpenAPIJSON(spec, "/spec.json")
	findings := out["api_security"].([]interface{})
	found := false
	for _, f := range findings {
		m := f.(map[string]interface{})
		if strings.Contains(m["message"].(string), "No security defined for GET /users") {
			found = true
			if m["severity"] != "MEDIUM" {
				t.Errorf("expected MEDIUM, got %v", m["severity"])
			}
		}
	}
	if !found {
		t.Errorf("expected missing-per-operation-security finding, got %+v", findings)
	}
}

func TestCheckOpenAPIJSON_GlobalSecuritySuppressesPathFinding(t *testing.T) {
	spec := mustSpec(t, `{
		"security": [{"apiKey": []}],
		"paths": {"/users": {"get": {"responses": {}}}}
	}`)
	out, _ := checkOpenAPIJSON(spec, "/spec.json")
	findings := out["api_security"].([]interface{})
	for _, f := range findings {
		m := f.(map[string]interface{})
		if strings.Contains(m["message"].(string), "No security defined") {
			t.Errorf("global security should suppress per-path findings, got %+v", m)
		}
	}
}

func TestCheckOpenAPIText(t *testing.T) {
	out, _ := checkOpenAPIText("openapi: 3.0.0\nservers:\n  - url: http://api.example.com\n", "/spec.yaml")
	findings := out["api_security"].([]interface{})
	// Missing securitySchemes (HIGH) + http:// (MEDIUM).
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d (%+v)", len(findings), findings)
	}

	// A spec that declares securitySchemes and only localhost http should be clean.
	clean, _ := checkOpenAPIText("securitySchemes:\n  apiKey: {}\nservers:\n  - url: http://localhost\n", "/spec.yaml")
	cf := clean["api_security"].([]interface{})
	if len(cf) != 0 {
		t.Errorf("expected 0 findings for clean spec, got %d (%+v)", len(cf), cf)
	}
}
