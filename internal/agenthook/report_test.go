package agenthook

import (
	"strings"
	"testing"
)

func TestPlural(t *testing.T) {
	if plural(1) != "" {
		t.Errorf("plural(1) should be empty")
	}
	for _, n := range []int{0, 2, 5} {
		if plural(n) != "s" {
			t.Errorf("plural(%d) should be 's'", n)
		}
	}
}

func TestRenderFindings(t *testing.T) {
	out := renderFindings([]Finding{
		{RuleID: "RULE-1", Severity: "high", Path: "a.go", Line: 12, Message: "why1", Fix: "fix1"},
		{RuleID: "RULE-2", Severity: "low", Path: "b.go", Line: 0, Message: "", Fix: ""},
	})
	if !strings.Contains(out, "[HIGH] RULE-1  a.go:12") {
		t.Errorf("missing formatted header with line:\n%s", out)
	}
	if !strings.Contains(out, "why: why1") || !strings.Contains(out, "fix: fix1") {
		t.Errorf("missing why/fix lines:\n%s", out)
	}
	// Line 0 should render path without ":0"; empty message/fix omit those lines.
	if !strings.Contains(out, "[LOW] RULE-2  b.go\n") {
		t.Errorf("expected location without line number for line 0:\n%s", out)
	}
	if strings.Contains(out, "b.go:0") {
		t.Errorf("should not render :0 for a zero line:\n%s", out)
	}
}

func TestBlockMessage(t *testing.T) {
	fs := []Finding{{RuleID: "R", Severity: "high", Path: "a.go", Line: 1, Message: "m"}}
	msg := blockMessage(fs, "high")
	if !strings.Contains(msg, "this edit introduced 1 security issue at or above \"high\"") {
		t.Errorf("unexpected block message:\n%s", msg)
	}
	if !strings.Contains(msg, "trishul-ignore[RULE-ID]") {
		t.Errorf("expected suppression hint:\n%s", msg)
	}

	// Plural form for multiple findings.
	two := blockMessage([]Finding{fs[0], fs[0]}, "medium")
	if !strings.Contains(two, "2 security issues") {
		t.Errorf("expected pluralized count:\n%s", two)
	}
}

func TestBashMessages(t *testing.T) {
	fs := []Finding{{RuleID: "AGENT-BASH-RMRF", Severity: "high", Message: "danger"}}
	if !strings.Contains(bashBlockMessage(fs), "blocked this command: 1 dangerous execution path") {
		t.Errorf("unexpected bash block message")
	}
	if !strings.Contains(bashWarnMessage(fs), "bash_guard=warn") {
		t.Errorf("warn message should mention bash_guard=warn")
	}
}

func TestSummaryMessage(t *testing.T) {
	if got := summaryMessage(1, 0); !strings.Contains(got, "checked 1 edit, blocked 0 issues") {
		t.Errorf("unexpected summary (singular edit, plural issues): %q", got)
	}
	if got := summaryMessage(3, 1); !strings.Contains(got, "checked 3 edits, blocked 1 issue\n") {
		t.Errorf("unexpected summary: %q", got)
	}
}
