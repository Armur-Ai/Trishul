package compliance

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/models"
)

func catByID(report []OWASPCategory, id string) OWASPCategory {
	for _, c := range report {
		if c.ID == id {
			return c
		}
	}
	return OWASPCategory{}
}

func TestMapFindingsOWASP(t *testing.T) {
	findings := []models.Finding{
		{CWE: "CWE-89"},   // A03 injection
		{CWE: "cwe-79"},   // A03 injection (needs normalization)
		{CWE: "22"},       // A01 broken access control (bare number)
		{CWE: "CWE-918"},  // A10 SSRF
		{CWE: ""},         // ignored
		{CWE: "CWE-9999"}, // unmapped, ignored
	}

	report := MapFindings(findings)
	if len(report) != len(OWASPTop10) {
		t.Fatalf("expected %d categories, got %d", len(OWASPTop10), len(report))
	}

	if got := catByID(report, "A03:2021").FindingCount; got != 2 {
		t.Errorf("A03 count = %d, want 2", got)
	}
	if got := catByID(report, "A01:2021").FindingCount; got != 1 {
		t.Errorf("A01 count = %d, want 1", got)
	}
	if got := catByID(report, "A10:2021").FindingCount; got != 1 {
		t.Errorf("A10 count = %d, want 1", got)
	}
	if got := catByID(report, "A03:2021").Status; got != "fail" {
		t.Errorf("A03 status = %q, want fail", got)
	}
	if got := catByID(report, "A05:2021").Status; got != "pass" {
		t.Errorf("A05 status = %q, want pass (no findings)", got)
	}
}

func TestMapFindingsOWASPDoesNotMutateGlobal(t *testing.T) {
	MapFindings([]models.Finding{{CWE: "CWE-89"}})
	for _, c := range OWASPTop10 {
		if c.FindingCount != 0 || c.Status != "" {
			t.Fatalf("global OWASPTop10 mutated: %+v", c)
		}
	}
}

func TestFormatOWASPReport(t *testing.T) {
	report := MapFindings([]models.Finding{{CWE: "CWE-89"}})
	out := FormatOWASPReport(report)
	if !strings.Contains(out, "OWASP Top 10 2021") {
		t.Error("report missing title")
	}
	if !strings.Contains(out, "A03:2021") {
		t.Error("report missing injection category")
	}
	if !strings.Contains(out, "✗") {
		t.Error("report missing fail icon for injection finding")
	}
}
