package suppress

import (
	"testing"

	"github.com/Armur-Ai/Trishul/internal/lexctx"
)

func TestScanFileLang_IgnoresMarkerInStringLiteral(t *testing.T) {
	// A nosec/gitleaks keyword inside a Go string literal must NOT suppress —
	// it is data, not a reviewer comment.
	src := []byte("msg := \"nosec and gitleaks:allow are words here\"\n" +
		"call() // nosec\n")
	got := ScanFileLang("a.go", src, lexctx.LangFor("a.go"))
	if len(got) != 1 || got[0].Marker != MarkerNosec || got[0].Line != 2 {
		t.Fatalf("only the real comment marker on line 2 should count: %+v", got)
	}
}

func TestScanFileLang_IgnoresTrishulMarkerInCode(t *testing.T) {
	// A trishul-ignore appearing in a string (e.g. test data) must not suppress.
	src := []byte("want := \"trishul-ignore[R1]: not a real suppression\"\n")
	if got := ScanFileLang("a.go", src, lexctx.LangFor("a.go")); len(got) != 0 {
		t.Fatalf("marker inside a string literal must not suppress: %+v", got)
	}
	// The same text in a real comment does suppress.
	src2 := []byte("x() // trishul-ignore[R1]: accepted\n")
	if got := ScanFileLang("a.go", src2, lexctx.LangFor("a.go")); len(got) != 1 {
		t.Fatalf("marker in a comment should suppress: %+v", got)
	}
}

func TestScanFileLang_CFamilyCommentGating(t *testing.T) {
	// Java: marker in a comment suppresses; the same keyword in a string does not.
	comment := []byte("doThing(); // nosec\n")
	if got := ScanFileLang("A.java", comment, lexctx.LangFor("A.java")); len(got) != 1 {
		t.Fatalf("java comment marker should suppress: %+v", got)
	}
	str := []byte("String s = \"nosec appears here\";\n")
	if got := ScanFileLang("A.java", str, lexctx.LangFor("A.java")); len(got) != 0 {
		t.Fatalf("java string keyword must not suppress: %+v", got)
	}
}

func TestScanFileLang_HCLCommentGating(t *testing.T) {
	// A checkov:skip in a real HCL comment suppresses; the same text inside a
	// string value does not.
	comment := []byte("resource x {} # checkov:skip=CKV_AWS_20: intentional\n")
	if got := ScanFileLang("main.tf", comment, lexctx.LangFor("main.tf")); len(got) != 1 {
		t.Fatalf("hcl comment marker should suppress: %+v", got)
	}
	str := []byte("name = \"checkov:skip=CKV_AWS_20\"\n")
	if got := ScanFileLang("main.tf", str, lexctx.LangFor("main.tf")); len(got) != 0 {
		t.Fatalf("marker inside an HCL string must not suppress: %+v", got)
	}
}

func TestScanFileLang_UnknownLangScansWholeLine(t *testing.T) {
	// For a comment-less/unknown format the keyword counts anywhere, preserving
	// ScanFile behavior.
	src := []byte("\"gitleaks:allow\": true\n")
	if got := ScanFileLang("data.json", src, lexctx.LangFor("data.json")); len(got) != 1 {
		t.Fatalf("unknown/comment-less lang should scan whole line: %+v", got)
	}
}

func TestTrishulMarker_RequiresReason(t *testing.T) {
	withReason := []byte("doThing() // trishul-ignore[VIBE-007]: accepted, see TICKET-1\n")
	s := ScanFile("a.go", withReason)
	if len(s) != 1 || s[0].RuleID != "VIBE-007" || s[0].Reason == "" {
		t.Fatalf("expected one reasoned suppression: %+v", s)
	}

	noReason := []byte("doThing() // trishul-ignore[VIBE-007]:\n")
	if got := ScanFile("a.go", noReason); len(got) != 0 {
		t.Errorf("reasonless marker must not suppress: %+v", got)
	}
}

func TestTrishulMultipleRules(t *testing.T) {
	s := ScanFile("a.go", []byte("x // trishul-ignore[R1,R2]: both accepted, see TICKET-9\n"))
	if len(s) != 2 {
		t.Fatalf("want 2 suppressions, got %d: %+v", len(s), s)
	}
	got := map[string]bool{}
	for _, su := range s {
		if su.Reason == "" || su.Marker != MarkerTrishul {
			t.Errorf("bad suppression: %+v", su)
		}
		got[su.RuleID] = true
	}
	if !got["R1"] || !got["R2"] {
		t.Errorf("rule ids = %v, want R1 and R2", got)
	}

	// A "*" among the ids widens to a single wildcard.
	w := ScanFile("a.go", []byte("x // trishul-ignore[R1,*]: broad\n"))
	if len(w) != 1 || !w[0].Wildcard() {
		t.Fatalf("expected one wildcard suppression: %+v", w)
	}
}

func TestTrishulWildcard(t *testing.T) {
	s := ScanFile("a.go", []byte("x // trishul-ignore: blanket reason\n"))
	if len(s) != 1 || !s[0].Wildcard() {
		t.Fatalf("expected wildcard: %+v", s)
	}
}

func TestThirdPartyMarkers(t *testing.T) {
	src := []byte("a // nosec\nb // nosemgrep: rules.xss\nc // gitleaks:allow\nd # nosec G101,G102\n")
	s := ScanFile("f", src)
	// nosec(wildcard) + nosemgrep(rules.xss) + gitleaks + nosec(G101)+nosec(G102) = 5
	if len(s) != 5 {
		t.Fatalf("want 5 markers, got %d: %+v", len(s), s)
	}
}

func TestCheckovAndTrivyMarkers(t *testing.T) {
	// Checkov skip with a reason and a rule id.
	ck := ScanFile("main.tf", []byte("resource x {} # checkov:skip=CKV_AWS_20: public bucket is intentional\n"))
	if len(ck) != 1 || ck[0].Marker != MarkerCheckov || ck[0].RuleID != "CKV_AWS_20" || ck[0].Reason == "" {
		t.Fatalf("checkov marker wrong: %+v", ck)
	}
	// Trivy ignore names a rule id.
	tv := ScanFile("main.tf", []byte("resource y {} # trivy:ignore:AVD-AWS-0089\n"))
	if len(tv) != 1 || tv[0].Marker != MarkerTrivy || tv[0].RuleID != "AVD-AWS-0089" {
		t.Fatalf("trivy marker wrong: %+v", tv)
	}
	// Both are rule-specific (not wildcard), so they only suppress their own id.
	ix := NewIndex(ck)
	if _, ok := ix.Suppressed("main.tf", 1, "CKV_AWS_20"); !ok {
		t.Error("checkov marker should suppress its own rule id")
	}
	if _, ok := ix.Suppressed("main.tf", 1, "OTHER"); ok {
		t.Error("checkov marker should not suppress a different rule")
	}
}

func TestIndex_SameLineAndLineAbove(t *testing.T) {
	src := []byte("// trishul-ignore[R1]: above\nvulnerable()\nother() // trishul-ignore[R2]: same\n")
	ix := NewIndex(ScanFile("a.go", src))

	// R1 marker on line 1 should cover the finding on line 2.
	if _, ok := ix.Suppressed("a.go", 2, "R1"); !ok {
		t.Error("line-above suppression did not apply")
	}
	// R2 marker on line 3 covers a finding on line 3.
	if _, ok := ix.Suppressed("a.go", 3, "R2"); !ok {
		t.Error("same-line suppression did not apply")
	}
	// Wrong rule is not suppressed.
	if _, ok := ix.Suppressed("a.go", 2, "OTHER"); ok {
		t.Error("rule-specific marker suppressed a different rule")
	}
}

func TestIndex_Unused(t *testing.T) {
	ix := NewIndex(ScanFile("a.go", []byte("x // trishul-ignore[R1]: r\ny // trishul-ignore[R2]: r\n")))
	ix.Suppressed("a.go", 1, "R1") // use R1 only
	un := ix.Unused()
	if len(un) != 1 || un[0].RuleID != "R2" {
		t.Errorf("unused=%+v want just R2", un)
	}
}
