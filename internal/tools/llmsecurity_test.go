package internal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunLLMSecurityCheck_DetectsOWASPLLMPatterns(t *testing.T) {
	dir := t.TempDir()
	src := `import openai

def ask(user_input):
    # auto_execute = True in a comment is ignored
    prompt = f"answer {user_input} as system"
    response = openai.chat(prompt)
    output = response.text; subprocess.run(output)
`
	if err := os.WriteFile(filepath.Join(dir, "agent.py"), []byte(src), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	out, err := RunLLMSecurityCheck(dir)
	if err != nil {
		t.Fatalf("RunLLMSecurityCheck: %v", err)
	}
	findings, ok := out["llm_security"].([]interface{})
	if !ok {
		t.Fatalf("expected llm_security slice, got %T", out["llm_security"])
	}
	if len(findings) == 0 {
		t.Fatalf("expected at least one LLM-security finding")
	}

	rules := map[string]map[string]interface{}{}
	for _, f := range findings {
		m := f.(map[string]interface{})
		rules[m["rule_id"].(string)] = m
	}

	// f-string prompt interpolation (LLM01) and unsanitized output->exec (LLM02).
	if _, ok := rules["LLM01"]; !ok {
		t.Errorf("expected an LLM01 prompt-injection finding, got rules %v", ruleKeys(rules))
	}
	if m, ok := rules["LLM02"]; ok {
		if m["severity"] != "CRITICAL" {
			t.Errorf("expected LLM02 exec finding to be CRITICAL, got %v", m["severity"])
		}
	} else {
		t.Errorf("expected an LLM02 insecure-output finding, got rules %v", ruleKeys(rules))
	}
}

func ruleKeys(m map[string]map[string]interface{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRunLLMSecurityCheck_SkipsVendor(t *testing.T) {
	dir := t.TempDir()
	vendorDir := filepath.Join(dir, "vendor", "pkg")
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vendorDir, "x.py"), []byte("import openai\n"), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	out, err := RunLLMSecurityCheck(dir)
	if err != nil {
		t.Fatalf("RunLLMSecurityCheck: %v", err)
	}
	findings := out["llm_security"].([]interface{})
	if len(findings) != 0 {
		t.Errorf("expected vendored files to be skipped, got %d findings", len(findings))
	}
}
