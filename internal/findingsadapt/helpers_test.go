package findingsadapt

import (
	"testing"

	"github.com/Armur-Ai/Trishul/internal/models"
)

func TestConfidenceFromBand(t *testing.T) {
	cases := map[string]float64{
		"HIGH": 0.9, "high": 0.9,
		"MEDIUM": 0.6, "MED": 0.6, " medium ": 0.6,
		"LOW":     0.3,
		"":        0.5, // default
		"unknown": 0.5,
	}
	for band, want := range cases {
		if got := confidenceFromBand(band); got != want {
			t.Errorf("confidenceFromBand(%q) = %v, want %v", band, got, want)
		}
	}
}

func TestFirstNonEmpty(t *testing.T) {
	if got := firstNonEmpty("", "  ", "x", "y"); got != "x" {
		t.Errorf("expected first non-blank 'x', got %q", got)
	}
	if got := firstNonEmpty("", "   "); got != "" {
		t.Errorf("expected empty when all blank, got %q", got)
	}
}

func TestFromModels_PreservesOrder(t *testing.T) {
	ms := []models.Finding{
		{RuleID: "R1", File: "a.go", Line: 1, Severity: models.Severity("HIGH"), Message: "m1"},
		{RuleID: "R2", File: "b.go", Line: 2, Severity: models.Severity("LOW"), Message: "m2"},
		{RuleID: "R3", File: "c.go", Line: 3, Severity: models.Severity("MEDIUM"), Message: "m3"},
	}
	out := FromModels(ms)
	if len(out) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(out))
	}
	for i, want := range []string{"R1", "R2", "R3"} {
		if out[i].RuleID != want {
			t.Errorf("position %d: expected %s, got %s", i, want, out[i].RuleID)
		}
	}
}

func TestFromModels_Empty(t *testing.T) {
	if out := FromModels(nil); len(out) != 0 {
		t.Errorf("expected empty slice, got %d", len(out))
	}
}
