package models

import "testing"

func TestComputePostureClean(t *testing.T) {
	p := ComputePosture(nil)
	// No findings: 100 + 10 zero-critical bonus, clamped to 100 -> grade A.
	if p.Score != 100 {
		t.Errorf("clean score = %d, want 100", p.Score)
	}
	if p.Grade != "A" {
		t.Errorf("clean grade = %q, want A", p.Grade)
	}
}

func TestComputePostureCounts(t *testing.T) {
	p := ComputePosture([]Finding{
		{Severity: SeverityCritical},
		{Severity: SeverityHigh},
		{Severity: SeverityHigh},
		{Severity: SeverityMedium},
		{Severity: SeverityLow},
		{Severity: SeverityInfo},
	})
	if p.Critical != 1 || p.High != 2 || p.Medium != 1 || p.Low != 1 || p.Info != 1 {
		t.Errorf("counts wrong: %+v", p)
	}
}

func TestComputePostureScoreAndGrade(t *testing.T) {
	// 1 critical: 100 - 20, no zero-critical bonus = 80 -> grade B.
	p := ComputePosture([]Finding{{Severity: SeverityCritical}})
	if p.Score != 80 {
		t.Errorf("score = %d, want 80", p.Score)
	}
	if p.Grade != "B" {
		t.Errorf("grade = %q, want B", p.Grade)
	}
}

func TestComputePostureClampsAtZero(t *testing.T) {
	var findings []Finding
	for i := 0; i < 10; i++ {
		findings = append(findings, Finding{Severity: SeverityCritical})
	}
	p := ComputePosture(findings)
	if p.Score != 0 {
		t.Errorf("score = %d, want 0 (clamped)", p.Score)
	}
	if p.Grade != "F" {
		t.Errorf("grade = %q, want F", p.Grade)
	}
}

func TestComputePostureZeroCriticalBonus(t *testing.T) {
	// Only a couple of lows: 100 - 1 + 10 bonus, clamped to 100 -> A.
	p := ComputePosture([]Finding{{Severity: SeverityLow}, {Severity: SeverityLow}})
	if p.Score != 100 {
		t.Errorf("score = %d, want 100 (zero-critical bonus keeps it maxed)", p.Score)
	}
	if p.Grade != "A" {
		t.Errorf("grade = %q, want A", p.Grade)
	}
}

func TestComputePostureGradeBoundaries(t *testing.T) {
	// Grade C: target a score in [60,75). Use highs (zero-critical bonus applies).
	// 3 high = 100 - 30 + 10 = 80 (B). 4 high = 100 - 40 + 10 = 70 (C).
	p := ComputePosture([]Finding{
		{Severity: SeverityHigh}, {Severity: SeverityHigh},
		{Severity: SeverityHigh}, {Severity: SeverityHigh},
	})
	if p.Score != 70 || p.Grade != "C" {
		t.Errorf("expected score 70 grade C, got score=%d grade=%s", p.Score, p.Grade)
	}
}
