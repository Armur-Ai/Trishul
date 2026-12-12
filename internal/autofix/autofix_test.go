package autofix

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/findings"
)

func TestPatch_Apply_Replace(t *testing.T) {
	src := "a\nb\nc\n"
	p := Patch{StartLine: 2, EndLine: 2, Replacement: "B"}
	out, err := p.Apply(src)
	if err != nil || out != "a\nB\nc\n" {
		t.Fatalf("replace: %q err=%v", out, err)
	}
}

func TestPatch_Apply_Insert(t *testing.T) {
	src := "a\nc"
	// insert before line 2 (EndLine = StartLine-1)
	p := Patch{StartLine: 2, EndLine: 1, Replacement: "b"}
	out, err := p.Apply(src)
	if err != nil || out != "a\nb\nc" {
		t.Fatalf("insert: %q err=%v", out, err)
	}
}

func TestPatch_Apply_Delete(t *testing.T) {
	src := "a\nb\nc"
	p := Patch{StartLine: 2, EndLine: 2, Replacement: ""}
	out, err := p.Apply(src)
	if err != nil || out != "a\nc" {
		t.Fatalf("delete: %q err=%v", out, err)
	}
}

func TestPatch_Apply_OutOfRange(t *testing.T) {
	if _, err := (Patch{StartLine: 9, EndLine: 9}).Apply("a\nb"); err == nil {
		t.Error("out-of-range patch should error")
	}
}

func TestRegisterAndFixFor(t *testing.T) {
	// isolate the registry for this test
	old := registry
	registry = map[string]Fixer{}
	defer func() { registry = old }()

	Register("R", func(f findings.Finding, src string) (Patch, bool) {
		return Patch{Path: f.Location.Path, StartLine: f.Location.StartLine, EndLine: f.Location.StartLine, Replacement: "FIXED"}, true
	})
	f := findings.Finding{RuleID: "R", Location: findings.Location{Path: "a.go", StartLine: 1}}
	p, ok := FixFor(f, "bad\nok\n")
	if !ok || p.Replacement != "FIXED" {
		t.Fatalf("FixFor: %+v ok=%v", p, ok)
	}
	// unknown rule -> no fix
	if _, ok := FixFor(findings.Finding{RuleID: "NONE"}, "x"); ok {
		t.Error("unknown rule should have no fix")
	}
}

func TestValidate(t *testing.T) {
	src := "danger\n"
	p := Patch{StartLine: 1, EndLine: 1, Replacement: "safe"}
	// rescan: a finding persists only while "danger" is still present
	rescan := func(patched string) int {
		if strings.Contains(patched, "danger") {
			return 1
		}
		return 0
	}
	if !Validate(p, src, 1, rescan) {
		t.Error("valid fix should pass (findings dropped)")
	}
	// a patch that doesn't reduce findings fails validation
	noop := Patch{StartLine: 1, EndLine: 1, Replacement: "danger"}
	if Validate(noop, src, 1, func(string) int { return 1 }) {
		t.Error("non-reducing patch should fail validation")
	}
}

func TestFixableRules_SortedAndComplete(t *testing.T) {
	rules := FixableRules()
	if len(rules) != Registered() {
		t.Fatalf("FixableRules len %d != Registered %d", len(rules), Registered())
	}
	// deterministic: sorted ascending
	for i := 1; i < len(rules); i++ {
		if rules[i-1] > rules[i] {
			t.Fatalf("not sorted at %d: %q > %q", i, rules[i-1], rules[i])
		}
	}
	// the known fixers are present
	want := map[string]bool{
		"SUPABASE-RLS-001":                      false,
		"EXPLOIT-PY-JINJA-AUTOESCAPE-001":       false,
		"EXPLOIT-WORDPRESS-DEBUG-001":           false,
		"EXPLOIT-LARAVEL-DEBUG-001":             false,
		"EXPLOIT-DJANGO-DEBUG-001":              false,
		"EXPLOIT-FLASK-DEBUG-001":               false,
		"EXPLOIT-SPRING-H2-CONSOLE-001":         false,
		"EXPLOIT-SPRING-STACKTRACE-001":         false,
		"EXPLOIT-RAILS-FORCE-SSL-001":           false,
		"EXPLOIT-DJANGO-INSECURE-TRANSPORT-001": false,
		"EXPLOIT-ASPNET-DEBUG-001":              false,
		"EXPLOIT-ASPNET-CUSTOMERRORS-OFF-001":   false,
		"EXPLOIT-ASPNET-TRACE-001":              false,
		"EXPLOIT-COOKIE-SECURE-001":             false,
		"EXPLOIT-COOKIE-HTTPONLY-001":           false,
		"EXPLOIT-DOCKER-TLS-NOVERIFY-001":       false,
	}
	for _, r := range rules {
		if _, ok := want[r]; ok {
			want[r] = true
		}
	}
	for r, seen := range want {
		if !seen {
			t.Errorf("expected %q in FixableRules", r)
		}
	}
}

// fakeRescan builds a RescanFunc that reports a Hit for RuleID on every line
// matching needle, so a test can model a rule that fires only while the
// offending text is present.
func fakeRescan(ruleID, needle string) RescanFunc {
	return func(patched string) []Hit {
		var hits []Hit
		for i, line := range strings.Split(patched, "\n") {
			if strings.Contains(line, needle) {
				hits = append(hits, Hit{RuleID: ruleID, Line: i + 1})
			}
		}
		return hits
	}
}

func TestValidateFix_AcceptsGoodFix(t *testing.T) {
	src := "DEBUG = True\n"
	p := Patch{StartLine: 1, EndLine: 1, Replacement: "DEBUG = False"}
	f := findings.Finding{RuleID: "R", Location: findings.Location{StartLine: 1}}
	if !ValidateFix(p, f, src, fakeRescan("R", "True")) {
		t.Error("a fix that clears the rule on the flagged line should be accepted")
	}
}

func TestValidateFix_RejectsNoOpFix(t *testing.T) {
	// A fixer whose output still leaves the rule firing on the same line.
	src := "DEBUG = True\n"
	p := Patch{StartLine: 1, EndLine: 1, Replacement: "DEBUG = True  # oops"}
	f := findings.Finding{RuleID: "R", Location: findings.Location{StartLine: 1}}
	if ValidateFix(p, f, src, fakeRescan("R", "True")) {
		t.Error("a fix that does not clear the finding must be rejected")
	}
}

func TestValidateFix_RejectsFixThatTradesForNewInstance(t *testing.T) {
	// Clears line 1 but introduces the same rule on a new line: count unchanged.
	src := "DEBUG = True\nok\n"
	p := Patch{StartLine: 1, EndLine: 1, Replacement: "safe\nDEBUG = True"}
	f := findings.Finding{RuleID: "R", Location: findings.Location{StartLine: 1}}
	if ValidateFix(p, f, src, fakeRescan("R", "DEBUG = True")) {
		t.Error("a fix that trades the finding for a new instance of the same rule must be rejected")
	}
}

func TestValidateFix_RejectsWhenRuleNotReproducible(t *testing.T) {
	// The single-file rescan never fires R, so there is nothing to verify.
	src := "clean\n"
	p := Patch{StartLine: 1, EndLine: 1, Replacement: "also clean"}
	f := findings.Finding{RuleID: "R", Location: findings.Location{StartLine: 1}}
	if ValidateFix(p, f, src, fakeRescan("R", "NEVER")) {
		t.Error("a finding the rescan cannot reproduce must be withheld")
	}
}

func TestValidateFix_IgnoresOtherRules(t *testing.T) {
	// Another rule keeps firing, but the target rule is cleared: still accepted.
	src := "DEBUG = True\nOTHER\n"
	p := Patch{StartLine: 1, EndLine: 1, Replacement: "DEBUG = False"}
	f := findings.Finding{RuleID: "R", Location: findings.Location{StartLine: 1}}
	rescan := func(patched string) []Hit {
		var hits []Hit
		for i, line := range strings.Split(patched, "\n") {
			if strings.Contains(line, "True") {
				hits = append(hits, Hit{RuleID: "R", Line: i + 1})
			}
			if strings.Contains(line, "OTHER") {
				hits = append(hits, Hit{RuleID: "OTHER-RULE", Line: i + 1})
			}
		}
		return hits
	}
	if !ValidateFix(p, f, src, rescan) {
		t.Error("an unrelated rule still firing must not block the fix for the target rule")
	}
}

func TestValidateFix_RejectsOutOfRangePatchAndNilRescan(t *testing.T) {
	f := findings.Finding{RuleID: "R", Location: findings.Location{StartLine: 1}}
	bad := Patch{StartLine: 99, EndLine: 99, Replacement: "x"}
	if ValidateFix(bad, f, "a\n", fakeRescan("R", "a")) {
		t.Error("a patch that fails to apply must be rejected")
	}
	ok := Patch{StartLine: 1, EndLine: 1, Replacement: "safe"}
	if ValidateFix(ok, f, "a\n", nil) {
		t.Error("a nil rescan must be rejected")
	}
}
