package sarifenrich

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/rules"
	"github.com/Armur-Ai/Trishul/pkg/sarif"
)

func TestHelpText(t *testing.T) {
	// Description only.
	if got := helpText(rules.RuleDef{Description: "desc only"}); got != "desc only" {
		t.Errorf("unexpected help text: %q", got)
	}
	// Description + fix joined by a blank line.
	got := helpText(rules.RuleDef{Description: "d", Fix: "do x"})
	if got != "d\n\nFix: do x" {
		t.Errorf("unexpected help text with fix: %q", got)
	}
}

func TestHelpMarkdown(t *testing.T) {
	md := helpMarkdown(rules.RuleDef{
		Title:       "SQL Injection",
		Description: "User input in a query.",
		Fix:         "Use parameterized queries.",
		Examples:    rules.Examples{Bad: "q(user)", Good: "q(?, user)"},
	})
	for _, want := range []string{
		"## SQL Injection",
		"User input in a query.",
		"### Fix",
		"Use parameterized queries.",
		"### Examples",
		"Bad:\n```\nq(user)\n```",
		"Good:\n```\nq(?, user)\n```",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}

	// No fix / no examples -> those sections omitted.
	minimal := helpMarkdown(rules.RuleDef{Title: "T", Description: "d"})
	if strings.Contains(minimal, "### Fix") || strings.Contains(minimal, "### Examples") {
		t.Errorf("unexpected sections for minimal def:\n%s", minimal)
	}
}

func TestRuleIDsInResults_DedupedSorted(t *testing.T) {
	run := &sarif.Run{Results: []sarif.Result{
		{RuleID: "B-002"},
		{RuleID: "A-001"},
		{RuleID: "B-002"}, // dup
		{RuleID: ""},      // skipped
	}}
	ids := ruleIDsInResults(run)
	if len(ids) != 2 {
		t.Fatalf("expected 2 unique ids, got %d (%v)", len(ids), ids)
	}
	if ids[0] != "A-001" || ids[1] != "B-002" {
		t.Errorf("expected sorted unique ids, got %v", ids)
	}
}
