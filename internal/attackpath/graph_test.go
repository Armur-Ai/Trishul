package attackpath

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/models"
)

func pathByName(g *AttackGraph, name string) *AttackPath {
	for i := range g.Paths {
		if g.Paths[i].Name == name {
			return &g.Paths[i]
		}
	}
	return nil
}

func TestBuildGraphSingleCWE(t *testing.T) {
	g := BuildGraph([]models.Finding{
		{ID: "f1", CWE: "CWE-89", File: "db.go", Line: 10, Severity: models.SeverityHigh},
	})
	p := pathByName(g, "SQL Injection → Full Database Access")
	if p == nil {
		t.Fatal("expected SQL injection path")
	}
	// entry_point -> vulnerability -> asset
	if len(p.NodeIDs) != 3 {
		t.Fatalf("expected 3 nodes in path, got %d", len(p.NodeIDs))
	}
	if p.Severity != "CRITICAL" {
		t.Errorf("severity = %q, want CRITICAL", p.Severity)
	}
	if p.Likelihood != "high" {
		t.Errorf("likelihood = %q, want high (single step)", p.Likelihood)
	}
}

func TestBuildGraphNormalizesCWE(t *testing.T) {
	// Finding reports CWE as a bare number; chain rule uses "CWE-918".
	g := BuildGraph([]models.Finding{
		{ID: "f1", CWE: "918", File: "proxy.go", Line: 5, Severity: models.SeverityHigh},
	})
	if pathByName(g, "SSRF → Cloud Credential Theft") == nil {
		t.Fatal("expected SSRF path from normalized bare-number CWE")
	}
}

func TestBuildGraphMultiCWERequiresAll(t *testing.T) {
	// Rule "Weak Crypto + Hardcoded Secret" needs both CWE-327 and CWE-798.
	gPartial := BuildGraph([]models.Finding{
		{ID: "f1", CWE: "CWE-327", File: "crypto.go", Line: 1, Severity: models.SeverityMedium},
	})
	if pathByName(gPartial, "Weak Crypto + Hardcoded Secret → Token Forgery") != nil {
		t.Error("multi-CWE rule should not match with only one CWE present")
	}

	gBoth := BuildGraph([]models.Finding{
		{ID: "f1", CWE: "CWE-327", File: "crypto.go", Line: 1, Severity: models.SeverityMedium},
		{ID: "f2", CWE: "CWE-798", File: "secret.go", Line: 2, Severity: models.SeverityHigh},
	})
	if pathByName(gBoth, "Weak Crypto + Hardcoded Secret → Token Forgery") == nil {
		t.Error("multi-CWE rule should match when all CWEs present")
	}
}

func TestBuildGraphEmptyAndUnmatched(t *testing.T) {
	g := BuildGraph([]models.Finding{
		{ID: "f1", CWE: ""},
		{ID: "f2", CWE: "CWE-9999"},
	})
	if len(g.Paths) != 0 {
		t.Fatalf("expected no paths, got %d", len(g.Paths))
	}
}

func TestBuildGraphSortsPathsByScoreDesc(t *testing.T) {
	g := BuildGraph([]models.Finding{
		{ID: "f1", CWE: "CWE-89", Severity: models.SeverityHigh},   // CRITICAL rule
		{ID: "f2", CWE: "CWE-22", Severity: models.SeverityMedium}, // HIGH rule
	})
	if len(g.Paths) < 2 {
		t.Fatalf("expected at least 2 paths, got %d", len(g.Paths))
	}
	for i := 1; i < len(g.Paths); i++ {
		if g.Paths[i-1].Score < g.Paths[i].Score {
			t.Fatalf("paths not sorted by score desc: %v", g.Paths)
		}
	}
}

func TestConfirmedFindingBoostsScore(t *testing.T) {
	base := BuildGraph([]models.Finding{{ID: "f1", CWE: "CWE-89"}})
	confirmed := BuildGraph([]models.Finding{{ID: "f1", CWE: "CWE-89", Confirmed: true}})
	bp := pathByName(base, "SQL Injection → Full Database Access")
	cp := pathByName(confirmed, "SQL Injection → Full Database Access")
	if bp == nil || cp == nil {
		t.Fatal("expected SQLi path in both graphs")
	}
	if cp.Score <= bp.Score {
		t.Errorf("confirmed score %.1f should exceed unconfirmed %.1f", cp.Score, bp.Score)
	}
}

func TestDeterministicNodeIDs(t *testing.T) {
	f := []models.Finding{{ID: "f1", CWE: "CWE-89", File: "db.go", Line: 10}}
	g1 := BuildGraph(f)
	g2 := BuildGraph(f)
	p1 := pathByName(g1, "SQL Injection → Full Database Access")
	p2 := pathByName(g2, "SQL Injection → Full Database Access")
	if p1.ID != p2.ID {
		t.Errorf("path IDs not deterministic: %q vs %q", p1.ID, p2.ID)
	}
}

func TestToMermaid(t *testing.T) {
	g := BuildGraph([]models.Finding{
		{ID: "f1", CWE: "CWE-89", File: "db.go", Line: 10, Severity: models.SeverityHigh},
	})
	p := pathByName(g, "SQL Injection → Full Database Access")
	if p == nil {
		t.Fatal("expected SQLi path")
	}
	m := p.ToMermaid(g)
	if !strings.HasPrefix(m, "graph LR") {
		t.Error("mermaid output should start with 'graph LR'")
	}
	if !strings.Contains(m, "-->") {
		t.Error("mermaid output should contain edges")
	}
	if !strings.Contains(m, "exploits") {
		t.Error("mermaid output should label the exploit edge")
	}
}

func TestAssessLikelihood(t *testing.T) {
	cases := map[int]string{0: "high", 1: "high", 2: "medium", 3: "medium", 4: "low"}
	for steps, want := range cases {
		if got := assessLikelihood(steps); got != want {
			t.Errorf("assessLikelihood(%d) = %q, want %q", steps, got, want)
		}
	}
}
