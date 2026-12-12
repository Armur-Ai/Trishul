// Package autofix provides deterministic, local fixes for findings (plan P4.2).
// A fix is offered only when it is deterministic and strictly local to the
// flagged line (or an append). Each Patch can be validated by re-scanning the
// patched file in memory (see Validate) — a fix that doesn't clear the finding,
// or introduces a new one, is discarded.
//
// Fixes are surfaced two ways: as a SARIF fixes[] entry (ToSARIFFix), which the
// PR gate attaches to fixable results so GitHub code scanning can offer to apply
// them (see internal/prgate.AttachFixes); and as a raw patch returned by the MCP
// trishul_suggest_fix tool. There is no GitHub ```suggestion-block renderer: the
// PR surfaces (check-run annotations and the summary comment) are not line-level
// review comments, so a suggestion block has nowhere to render.
package autofix

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/findings"
)

// Patch is a local, line-based replacement. Lines are 1-based and inclusive.
type Patch struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	Replacement string `json:"replacement"`
}

// Apply returns src with lines [StartLine,EndLine] replaced by Replacement. A
// patch whose EndLine is StartLine-1 is an insertion before StartLine; a patch
// at len(lines)+1 appends. Out-of-range patches return an error.
func (p Patch) Apply(src string) (string, error) {
	lines := strings.Split(src, "\n")
	// Trailing newline produces a final empty element; track it to restore.
	n := len(lines)
	if p.StartLine < 1 || p.EndLine < p.StartLine-1 || p.StartLine > n+1 || p.EndLine > n {
		return "", fmt.Errorf("patch %s lines [%d,%d] out of range (file has %d lines)", p.Path, p.StartLine, p.EndLine, n)
	}
	repl := strings.Split(p.Replacement, "\n")
	if p.Replacement == "" {
		repl = nil // pure deletion
	}
	out := make([]string, 0, n)
	out = append(out, lines[:p.StartLine-1]...)
	out = append(out, repl...)
	if p.EndLine < n {
		out = append(out, lines[p.EndLine:]...)
	}
	return strings.Join(out, "\n"), nil
}

// Fixer produces a Patch for a finding, or ok=false if it cannot.
type Fixer func(f findings.Finding, src string) (Patch, bool)

var registry = map[string]Fixer{}

// Register associates a fixer with a rule id. Later registrations win (so a more
// specific fixer can override a default).
func Register(ruleID string, fx Fixer) { registry[ruleID] = fx }

// FixFor returns a validated patch for a finding, if a fixer is registered and
// the patch is in range. Callers pass a rescan to confirm the fix clears the
// finding (see Validate); FixFor itself only builds and range-checks the patch.
func FixFor(f findings.Finding, src string) (Patch, bool) {
	fx, ok := registry[f.RuleID]
	if !ok {
		return Patch{}, false
	}
	p, ok := fx(f, src)
	if !ok {
		return Patch{}, false
	}
	if _, err := p.Apply(src); err != nil {
		return Patch{}, false
	}
	return p, true
}

// Validate applies the patch and re-scans the patched source; it returns true
// only when the patched file produces strictly fewer findings than before (the
// fix removed at least the target without adding new ones). rescan returns the
// finding count for a given source.
//
// Validate is the coarse, count-only primitive. Fix surfaces should gate on
// ValidateFix, which re-scans in memory and is rule- and location-aware.
func Validate(p Patch, src string, before int, rescan func(patched string) int) bool {
	patched, err := p.Apply(src)
	if err != nil {
		return false
	}
	return rescan(patched) < before
}

// Hit is one rule match from an in-memory rescan of a single file: the rule that
// fired and the 1-based line it fired on.
type Hit struct {
	RuleID string
	Line   int
}

// RescanFunc re-scans a single patched source in memory and returns the rule
// hits it produces. Implementations must not write to disk and must be
// deterministic, so the same patched source always yields the same hits.
type RescanFunc func(patched string) []Hit

// countRule counts the hits whose rule is id.
func countRule(hits []Hit, id string) int {
	n := 0
	for _, h := range hits {
		if h.RuleID == id {
			n++
		}
	}
	return n
}

// ValidateFix gates a suggested fix on an in-memory rescan of the patched file.
// It is the strengthened validation the fix surfaces use so an unverified fix is
// never surfaced: the SARIF prgate.AttachFixes path and the MCP suggest_fix path
// both call it instead of trusting FixFor's patch.
//
// The fix is accepted only when ALL of the following hold, where the finding's
// own rule is f.RuleID:
//
//   - the rule actually fires in the ORIGINAL source (so there is something to
//     verify — a fix for a finding the single-file rescan cannot reproduce is
//     conservatively withheld);
//   - applying the patch strictly reduces how many times that rule fires in the
//     file (it cleared at least the target and did not trade it for a new
//     instance of the same rule); and
//   - no hit of that rule remains on the finding's original line.
//
// Any other rule's findings are ignored: a fixer is only responsible for the
// finding it targets. A patch that fails to apply is rejected.
func ValidateFix(p Patch, f findings.Finding, src string, rescan RescanFunc) bool {
	if rescan == nil {
		return false
	}
	patched, err := p.Apply(src)
	if err != nil {
		return false
	}
	before := countRule(rescan(src), f.RuleID)
	if before == 0 {
		return false
	}
	afterHits := rescan(patched)
	if countRule(afterHits, f.RuleID) >= before {
		return false
	}
	if line := f.Location.StartLine; line > 0 {
		for _, h := range afterHits {
			if h.RuleID == f.RuleID && h.Line == line {
				return false
			}
		}
	}
	return true
}

// Registered reports how many fixers are registered (diagnostics/tests).
func Registered() int { return len(registry) }

// FixableRules returns the rule ids that have a registered fixer, sorted so the
// result is deterministic. Callers (e.g. the MCP server) use it to advertise
// which findings can be auto-fixed instead of probing rule by rule.
func FixableRules() []string {
	out := make([]string, 0, len(registry))
	for id := range registry {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
