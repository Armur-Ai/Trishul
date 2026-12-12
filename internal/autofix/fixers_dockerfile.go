package autofix

import (
	"regexp"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/findings"
)

// Dockerfile TLS-verification fixer (P4.2). The detector flags a RUN step that
// downloads content with certificate checking turned off. The fix removes just
// the insecure flag from the flagged line, so the download then verifies TLS as
// normal. It is strictly local (one line) and deterministic; each removal is a
// surgical deletion that leaves the rest of the command intact.

var (
	// Long flags: remove the flag together with the single whitespace before it.
	dockerInsecureLongRe = regexp.MustCompile(`(?i)\s--insecure\b`)
	dockerNoCheckCertRe  = regexp.MustCompile(`(?i)\s--no-check-certificate\b`)
	// A short-flag cluster that is only -k (no other letters): drop the whole
	// ` -k` token, since a bare `-` left behind would be an invalid argument.
	dockerShortKAloneRe = regexp.MustCompile(`(?i)\s-k\b`)
	// A short-flag cluster ending in k with other letters (e.g. -sSLk): drop
	// only the trailing k, preserving the rest of the cluster (-> -sSL).
	dockerShortKClusterRe = regexp.MustCompile(`(?i)(\s-[a-z]+)k\b`)
)

func init() {
	Register("EXPLOIT-DOCKER-TLS-NOVERIFY-001", fixDockerTLSNoVerify)
}

// fixDockerTLSNoVerify removes a curl -k/--insecure or wget
// --no-check-certificate flag from the flagged Dockerfile line. It returns
// ok=false when the flagged line carries no such flag (so nothing is changed).
func fixDockerTLSNoVerify(f findings.Finding, src string) (Patch, bool) {
	ln := f.Location.StartLine
	if ln < 1 {
		return Patch{}, false
	}
	lines := strings.Split(src, "\n")
	if ln > len(lines) {
		return Patch{}, false
	}
	orig := lines[ln-1]
	fixed := orig
	fixed = dockerInsecureLongRe.ReplaceAllString(fixed, "")
	fixed = dockerNoCheckCertRe.ReplaceAllString(fixed, "")
	fixed = dockerShortKClusterRe.ReplaceAllString(fixed, "${1}")
	fixed = dockerShortKAloneRe.ReplaceAllString(fixed, "")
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
