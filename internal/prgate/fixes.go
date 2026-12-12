package prgate

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/autofix"
	"github.com/Armur-Ai/Trishul/internal/findings"
	"github.com/Armur-Ai/Trishul/internal/memscan"
	"github.com/Armur-Ai/Trishul/pkg/sarif"
)

// AttachFixes adds a SARIF fixes[] entry to every result whose rule has a
// registered autofix fixer and for which a deterministic, in-range patch can be
// built from the result's on-disk source AND verified by an in-memory rescan of
// the patched file (autofix.ValidateFix): a patch that does not actually clear
// the finding is withheld rather than offered. GitHub code scanning renders a
// surviving entry as an applyable "suggested fix" on the finding.
//
// root is the scanned checkout. Result URIs are repo-relative (normalizeSARIF
// runs first), so source is read from root/<uri>. The step is additive and
// deterministic: a result whose rule has no fixer, whose source cannot be read,
// or for which no patch applies is left unchanged (no fixes[] entry), and a
// result that already carries fixes is not touched. Source files are read as
// text only — never executed — so this is safe on untrusted PR heads.
func AttachFixes(log *sarif.Log, root string) {
	if log == nil {
		return
	}
	fixable := map[string]bool{}
	for _, id := range autofix.FixableRules() {
		fixable[id] = true
	}
	if len(fixable) == 0 {
		return
	}
	// Cache each source read (ok=false marks a path we could not/should not read)
	// so a file with many findings is read once and deterministically.
	type cached struct {
		src string
		ok  bool
	}
	cache := map[string]cached{}
	read := func(uri string) (string, bool) {
		if c, seen := cache[uri]; seen {
			return c.src, c.ok
		}
		src, ok := readWithinRoot(root, uri)
		cache[uri] = cached{src, ok}
		return src, ok
	}

	for ri := range log.Runs {
		for i := range log.Runs[ri].Results {
			r := &log.Runs[ri].Results[i]
			if len(r.Fixes) > 0 || !fixable[r.RuleID] || len(r.Locations) == 0 {
				continue
			}
			loc := r.Locations[0].PhysicalLocation
			uri := loc.ArtifactLocation.URI
			if uri == "" {
				continue
			}
			line := 0
			if loc.Region != nil {
				line = loc.Region.StartLine
			}
			src, ok := read(uri)
			if !ok {
				continue
			}
			f := findings.Finding{
				RuleID:   r.RuleID,
				Message:  r.Message.Text,
				Location: findings.Location{Path: uri, StartLine: line},
			}
			patch, ok := autofix.FixFor(f, src)
			if !ok {
				continue
			}
			// Gate on an in-memory rescan of the patched file: only attach a fix
			// that genuinely clears the finding (and introduces no new instance of
			// its rule). An unverified fix is withheld rather than offered to
			// GitHub code scanning. The rescan reads nothing from disk.
			rescan := func(patched string) []autofix.Hit { return memscan.RuleHits(uri, []byte(patched)) }
			if !autofix.ValidateFix(patch, f, src, rescan) {
				continue
			}
			r.Fixes = []sarif.Fix{autofix.ToSARIFFix(patch, "Trishul: deterministic fix for "+r.RuleID)}
		}
	}
}

// readWithinRoot reads uri resolved against root, refusing any path that escapes
// root (absolute or ..-traversal) so a malicious SARIF URI can't read outside
// the checkout. It returns ok=false on any such refusal or read error.
func readWithinRoot(root, uri string) (string, bool) {
	clean := filepath.Clean(filepath.FromSlash(uri))
	if filepath.IsAbs(clean) {
		return "", false
	}
	full := filepath.Join(root, clean)
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", false
	}
	return string(data), true
}
