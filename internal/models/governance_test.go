package models

import (
	"strings"
	"testing"
	"time"
)

func TestDefaultSLA(t *testing.T) {
	sla := DefaultSLA()
	if sla.Critical != 24*time.Hour {
		t.Errorf("critical SLA = %v, want 24h", sla.Critical)
	}
	if sla.Low != 90*24*time.Hour {
		t.Errorf("low SLA = %v, want 90d", sla.Low)
	}
}

func TestCheckSLAWithinAndOverdue(t *testing.T) {
	sla := DefaultSLA()

	// Detected 1h ago, critical 24h SLA -> within, time left ~23h.
	within := CheckSLA(SeverityCritical, time.Now().Add(-time.Hour), sla)
	if within.Overdue {
		t.Error("recent critical should be within SLA")
	}
	if within.TimeLeft <= 0 {
		t.Errorf("expected positive time left, got %v", within.TimeLeft)
	}

	// Detected 48h ago, critical 24h SLA -> overdue by ~24h.
	overdue := CheckSLA(SeverityCritical, time.Now().Add(-48*time.Hour), sla)
	if !overdue.Overdue {
		t.Error("48h-old critical should be overdue")
	}
	if overdue.OverdueBy <= 0 {
		t.Errorf("expected positive overdue duration, got %v", overdue.OverdueBy)
	}
}

func TestCheckSLAInfoUsesOneYear(t *testing.T) {
	st := CheckSLA(SeverityInfo, time.Now(), DefaultSLA())
	// Deadline should be ~1 year out, so well within SLA.
	if st.Overdue {
		t.Error("fresh INFO finding should not be overdue")
	}
	if st.Deadline.Before(time.Now().Add(300 * 24 * time.Hour)) {
		t.Errorf("INFO deadline should be ~1 year out, got %v", st.Deadline)
	}
}

func TestEstimateDebt(t *testing.T) {
	debt := EstimateDebt([]Finding{
		{Severity: SeverityCritical}, // 8
		{Severity: SeverityHigh},     // 4
		{Severity: SeverityMedium},   // 2
		{Severity: SeverityLow},      // 0.5
		{Severity: SeverityInfo},     // 0.25 (counts toward total only)
	})
	if debt.CriticalHours != 8.0 {
		t.Errorf("critical hours = %v, want 8", debt.CriticalHours)
	}
	if debt.TotalHours != 14.8 {
		t.Errorf("total hours = %v, want 14.8", debt.TotalHours)
	}
}

func TestFormatDebt(t *testing.T) {
	out := FormatDebt(EstimateDebt([]Finding{{Severity: SeverityCritical}, {Severity: SeverityCritical}}))
	if !strings.Contains(out, "Security Debt Summary") {
		t.Error("missing title")
	}
	if !strings.Contains(out, "16.0h") {
		t.Errorf("expected total 16.0h, got:\n%s", out)
	}
	if !strings.Contains(out, "engineering days") {
		t.Error("missing engineering-days estimate")
	}
}

func TestCheckNeverAllowByRuleID(t *testing.T) {
	findings := []Finding{
		{RuleID: "G401", Severity: SeverityMedium},
		{RuleID: "OTHER", Severity: SeverityLow},
	}
	v := CheckNeverAllow(findings, []NeverAllowRule{{RuleID: "g401"}}) // case-insensitive
	if len(v) != 1 || v[0].RuleID != "G401" {
		t.Errorf("expected 1 rule-id violation, got %v", v)
	}
}

func TestCheckNeverAllowBySeverityThreshold(t *testing.T) {
	findings := []Finding{
		{Severity: SeverityCritical},
		{Severity: SeverityHigh},
		{Severity: SeverityLow},
	}
	v := CheckNeverAllow(findings, []NeverAllowRule{{Severity: "high"}})
	// critical and high are >= high; low is not.
	if len(v) != 2 {
		t.Errorf("expected 2 severity violations, got %d", len(v))
	}
}

func TestCheckNeverAllowCWENormalized(t *testing.T) {
	// Rule CWE and finding CWE use different shapes; they should still match.
	findings := []Finding{{CWE: "89", Severity: SeverityHigh}}
	v := CheckNeverAllow(findings, []NeverAllowRule{{CWE: "CWE-89"}})
	if len(v) != 1 {
		t.Errorf("bare-number finding CWE should match canonical rule CWE, got %d violations", len(v))
	}
}

func TestCheckNeverAllowNoRulesNoViolations(t *testing.T) {
	v := CheckNeverAllow([]Finding{{CWE: "CWE-89"}}, nil)
	if len(v) != 0 {
		t.Errorf("expected no violations with no rules, got %d", len(v))
	}
}
