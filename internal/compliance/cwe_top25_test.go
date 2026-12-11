package compliance

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/models"
)

func entryByID(report []CWETop25Entry, id string) CWETop25Entry {
	for _, e := range report {
		if e.ID == id {
			return e
		}
	}
	return CWETop25Entry{}
}

func TestCWETop25IDsLookup(t *testing.T) {
	if len(CWETop25) != 25 {
		t.Fatalf("expected 25 entries, got %d", len(CWETop25))
	}
	if !CWETop25IDs["CWE-787"] {
		t.Error("CWE-787 should be in the Top 25 set")
	}
	if CWETop25IDs["CWE-9999"] {
		t.Error("CWE-9999 should not be in the Top 25 set")
	}
	// Every list entry must be reachable through the lookup set.
	for _, e := range CWETop25 {
		if !CWETop25IDs[e.ID] {
			t.Errorf("entry %s missing from lookup set", e.ID)
		}
	}
}

func TestMapFindingsToCWETop25(t *testing.T) {
	findings := []models.Finding{
		{CWE: "CWE-89"},   // rank 3
		{CWE: "89"},       // rank 3 again (bare number)
		{CWE: "cwe-787"},  // rank 1 (needs normalization)
		{CWE: ""},         // ignored
		{CWE: "CWE-9999"}, // not in top 25, ignored
	}

	report := MapFindingsToCWETop25(findings)
	if got := entryByID(report, "CWE-89").FindingCount; got != 2 {
		t.Errorf("CWE-89 count = %d, want 2", got)
	}
	if got := entryByID(report, "CWE-787").FindingCount; got != 1 {
		t.Errorf("CWE-787 count = %d, want 1", got)
	}
	if got := entryByID(report, "CWE-89").Status; got != "fail" {
		t.Errorf("CWE-89 status = %q, want fail", got)
	}
	if got := entryByID(report, "CWE-416").Status; got != "pass" {
		t.Errorf("CWE-416 status = %q, want pass", got)
	}
}

func TestMapFindingsToCWETop25DoesNotMutateGlobal(t *testing.T) {
	MapFindingsToCWETop25([]models.Finding{{CWE: "CWE-89"}})
	for _, e := range CWETop25 {
		if e.FindingCount != 0 || e.Status != "" {
			t.Fatalf("global CWETop25 mutated: %+v", e)
		}
	}
}

func TestFormatCWETop25Report(t *testing.T) {
	report := MapFindingsToCWETop25([]models.Finding{{CWE: "CWE-89"}})
	out := FormatCWETop25Report(report)
	if !strings.Contains(out, "CWE Top 25") {
		t.Error("report missing title")
	}
	if !strings.Contains(out, "CWE-89") {
		t.Error("report missing CWE-89 row")
	}
}
