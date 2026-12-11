package agenthook

import "testing"

func TestFixHint(t *testing.T) {
	cases := map[string]string{
		"AGENT-EXEC-001":    "Remove or pin this install/build/CI step; never fetch-and-run remote code or read/write credential files.",
		"AGENT-SURFACE-002": "Review this agent-surface change for injected instructions or unexpected permission/MCP/tool grants.",
		"CWE-798":           "Remove the hard-coded secret; load it from an environment variable or a secret manager instead.",
		"CWE-89":            "Address the referenced weakness (CWE-89) before the agent relies on this code.",
		"OTHER-1":           "Review and remediate this finding, or add a reviewed inline suppression with a reason.",
	}
	for rule, want := range cases {
		if got := fixHint(rule); got != want {
			t.Errorf("fixHint(%q) = %q, want %q", rule, got, want)
		}
	}
}

func TestApplySuppressions_ConfigExclude(t *testing.T) {
	fs := []Finding{
		{RuleID: "AGENT-EXEC-001", Path: "a.sh", Line: 1},
		{RuleID: "AGENT-SURFACE-002", Path: "a.sh", Line: 2},
		{RuleID: "CWE-798", Path: "a.sh", Line: 3},
	}
	cfg := Config{RulesExclude: []string{"AGENT-EXEC-*", "CWE-798"}}

	kept := applySuppressions(fs, "a.sh", []byte("echo hi\n"), cfg)
	if len(kept) != 1 {
		t.Fatalf("expected 1 finding kept after exclusions, got %d (%+v)", len(kept), kept)
	}
	if kept[0].RuleID != "AGENT-SURFACE-002" {
		t.Errorf("expected only AGENT-SURFACE-002 to survive, got %s", kept[0].RuleID)
	}
}
