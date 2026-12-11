package autofix

import (
	"regexp"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/findings"
)

// Config-flag fixers (P4.2). A whole class of high-confidence findings is simply
// a dangerous boolean/flag on a single line (debug mode on, auto-escaping off);
// the remediation is to flip that one flag. lineReplaceFixer builds a fixer that
// rewrites exactly the finding's flagged line and nothing else, so the change is
// deterministic and strictly local.

// lineReplaceFixer returns a Fixer that applies re.ReplaceAllString(line, repl)
// to the single line named by the finding's Location.StartLine. The fix is
// offered only when the line number is known and in range AND the replacement
// actually changes that line (i.e. the pattern was present) — otherwise it
// returns ok=false and no suggestion is made.
func lineReplaceFixer(re *regexp.Regexp, repl string) Fixer {
	return func(f findings.Finding, src string) (Patch, bool) {
		ln := f.Location.StartLine
		if ln < 1 {
			return Patch{}, false
		}
		lines := strings.Split(src, "\n")
		if ln > len(lines) {
			return Patch{}, false
		}
		orig := lines[ln-1]
		fixed := re.ReplaceAllString(orig, repl)
		if fixed == orig {
			return Patch{}, false
		}
		return Patch{
			Path:        f.Location.Path,
			StartLine:   ln,
			EndLine:     ln,
			Replacement: fixed,
		}, true
	}
}

// jinjaAutoescapeFixRe captures the `autoescape =` prefix so only the False
// literal is rewritten to True, preserving the author's spacing.
var jinjaAutoescapeFixRe = regexp.MustCompile(`(\bautoescape\s*=\s*)False\b`)

func init() {
	// EXPLOIT-PY-JINJA-AUTOESCAPE-001: turn auto-escaping back on by flipping the
	// explicit autoescape=False to autoescape=True on the flagged line.
	Register("EXPLOIT-PY-JINJA-AUTOESCAPE-001", lineReplaceFixer(jinjaAutoescapeFixRe, "${1}True"))
}
