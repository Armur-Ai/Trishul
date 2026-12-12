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

// replacePair is one (pattern, replacement) alternative for
// multiLineReplaceFixer.
type replacePair struct {
	re   *regexp.Regexp
	repl string
}

// multiLineReplaceFixer returns a Fixer that rewrites the finding's flagged line
// using the first pair whose pattern is present on it (and whose replacement
// actually changes the line). Pairs are tried in order, which lets one rule id
// cover several equivalent forms — e.g. a Python `SETTING = False` and a JS
// `secure: false` — each with the correct boolean literal. If no pair matches,
// no fix is offered. Like lineReplaceFixer, it only ever rewrites the single
// flagged line.
func multiLineReplaceFixer(pairs ...replacePair) Fixer {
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
		for _, p := range pairs {
			if fixed := p.re.ReplaceAllString(orig, p.repl); fixed != orig {
				return Patch{Path: f.Location.Path, StartLine: ln, EndLine: ln, Replacement: fixed}, true
			}
		}
		return Patch{}, false
	}
}

// jinjaAutoescapeFixRe captures the `autoescape =` prefix so only the False
// literal is rewritten to True, preserving the author's spacing.
var jinjaAutoescapeFixRe = regexp.MustCompile(`(\bautoescape\s*=\s*)False\b`)

// wpDebugFixRe captures the `define('WP_DEBUG'/'WP_DEBUG_DISPLAY', ` prefix so
// only the trailing true literal is flipped to false. Case-insensitive to match
// the detector (TRUE/True all count), while the prefix is preserved verbatim.
var wpDebugFixRe = regexp.MustCompile(`(?i)(define\s*\(\s*['"]WP_DEBUG(?:_DISPLAY)?['"]\s*,\s*)true\b`)

// laravelDebugFixRe captures `APP_DEBUG=` (with optional surrounding spaces and
// an optional opening quote) so the true literal becomes false. Kept to the
// literal `true` only — a quoted/non-boolean value is left to a human.
var laravelDebugFixRe = regexp.MustCompile(`(?i)(\bAPP_DEBUG\s*=\s*["']?)true(["']?)`)

// djangoDebugFixRe captures the `DEBUG =` prefix so the Python literal True
// becomes False. Python booleans are case-sensitive, so True/False keep their
// capitalisation.
var djangoDebugFixRe = regexp.MustCompile(`(\bDEBUG\s*=\s*)True\b`)

// flaskDebugFixRe captures any of the three Flask debug constructs the detector
// flags — `.run(debug=True)`, `app.debug = True`, `config['DEBUG'] = True` — up
// to the True literal, so only that literal is flipped to False.
var flaskDebugFixRe = regexp.MustCompile(`((?:\bdebug\s*=\s*|\[\s*['"]DEBUG['"]\s*\]\s*=\s*))True\b`)

// springH2FixRe captures `h2.console.enabled =`/`:` so the trailing true becomes
// false, in both properties (=) and YAML (:) forms.
var springH2FixRe = regexp.MustCompile(`(?i)(h2\.console\.enabled\s*[=:]\s*)true`)

// springStacktraceFixRe captures `include-stacktrace =`/`:` so the `always`
// value (the only value the detector flags) becomes `never`, in both properties
// (=) and YAML (:) forms. The prefix is preserved verbatim.
var springStacktraceFixRe = regexp.MustCompile(`(?i)(include-stacktrace\s*[=:]\s*)always`)

// railsForceSSLFixRe captures `config.force_ssl =` so the false literal becomes
// true. Ruby booleans are lowercase; the prefix (and spacing) is preserved.
var railsForceSSLFixRe = regexp.MustCompile(`(\bconfig\.force_ssl\s*=\s*)false\b`)

// djangoSSLRedirectFixRe captures `SECURE_SSL_REDIRECT =` so the Python False
// literal becomes True. Scoped to this one setting only: the same rule also
// flags SECURE_HSTS_SECONDS = 0, but choosing an HSTS max-age is a policy
// decision left to a human, so an HSTS line yields no fix.
var djangoSSLRedirectFixRe = regexp.MustCompile(`(\bSECURE_SSL_REDIRECT\s*=\s*)False\b`)

// ASP.NET web.config attribute flips. Each regex is anchored to its own XML
// element so only that element's attribute on the flagged line is touched, and
// the detector guarantees the element is present. Case-insensitive to match the
// detector (attribute names and values in .NET config are case-insensitive).

// aspnetDebugFixRe captures `<compilation ... debug="` so the true value turns
// false — disables debug builds.
var aspnetDebugFixRe = regexp.MustCompile(`(?i)(<compilation[^>]*\bdebug\s*=\s*")true(")`)

// aspnetCustomErrorsFixRe captures `<customErrors ... mode="` so Off becomes
// RemoteOnly — the canonical production value (details locally, not to clients).
var aspnetCustomErrorsFixRe = regexp.MustCompile(`(?i)(<customErrors[^>]*\bmode\s*=\s*")Off(")`)

// aspnetTraceFixRe captures `<trace ... enabled="` so the true value turns false
// — disables trace.axd request/trace exposure.
var aspnetTraceFixRe = regexp.MustCompile(`(?i)(<trace[^>]*\benabled\s*=\s*")true(")`)

// Insecure-cookie flag fixers flip an explicitly-disabled security flag back on.
// The detector flags only explicit disabling (= False / : false), so the fix is
// a boolean flip, never adding a missing attribute. Two forms per flag: a Django
// SETTING = False (Python True) and a JS cookie option : false (lowercase true).

// cookieSecurePyFixRe captures the Django SESSION_COOKIE_SECURE /
// CSRF_COOKIE_SECURE prefix; cookieSecureJSFixRe the `secure: false` option.
var cookieSecurePyFixRe = regexp.MustCompile(`((?:SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE)\s*=\s*)False\b`)
var cookieSecureJSFixRe = regexp.MustCompile(`(\bsecure\s*:\s*)false\b`)

// cookieHTTPOnlyPyFixRe captures the Django SESSION_COOKIE_HTTPONLY prefix;
// cookieHTTPOnlyJSFixRe the `httpOnly: false` option.
var cookieHTTPOnlyPyFixRe = regexp.MustCompile(`(\bSESSION_COOKIE_HTTPONLY\s*=\s*)False\b`)
var cookieHTTPOnlyJSFixRe = regexp.MustCompile(`(\bhttpOnly\s*:\s*)false\b`)

func init() {
	// EXPLOIT-PY-JINJA-AUTOESCAPE-001: turn auto-escaping back on by flipping the
	// explicit autoescape=False to autoescape=True on the flagged line.
	Register("EXPLOIT-PY-JINJA-AUTOESCAPE-001", lineReplaceFixer(jinjaAutoescapeFixRe, "${1}True"))

	// EXPLOIT-WORDPRESS-DEBUG-001: turn off debug output in wp-config.php by
	// flipping define('WP_DEBUG'/'WP_DEBUG_DISPLAY', true) to false.
	Register("EXPLOIT-WORDPRESS-DEBUG-001", lineReplaceFixer(wpDebugFixRe, "${1}false"))

	// EXPLOIT-LARAVEL-DEBUG-001: disable debug mode in a live .env by flipping
	// APP_DEBUG=true to APP_DEBUG=false on the flagged line.
	Register("EXPLOIT-LARAVEL-DEBUG-001", lineReplaceFixer(laravelDebugFixRe, "${1}false${2}"))

	// EXPLOIT-DJANGO-DEBUG-001: ship with debug off by flipping DEBUG = True to
	// DEBUG = False on the flagged settings line.
	Register("EXPLOIT-DJANGO-DEBUG-001", lineReplaceFixer(djangoDebugFixRe, "${1}False"))

	// EXPLOIT-FLASK-DEBUG-001: turn off the interactive debugger by flipping the
	// debug=True / .debug=True / config['DEBUG']=True on the flagged line.
	Register("EXPLOIT-FLASK-DEBUG-001", lineReplaceFixer(flaskDebugFixRe, "${1}False"))

	// EXPLOIT-SPRING-H2-CONSOLE-001: disable the H2 web console by flipping
	// h2.console.enabled=true to false (properties or YAML).
	Register("EXPLOIT-SPRING-H2-CONSOLE-001", lineReplaceFixer(springH2FixRe, "${1}false"))

	// EXPLOIT-SPRING-STACKTRACE-001: stop leaking stack traces by flipping
	// server.error.include-stacktrace=always to never on the flagged line.
	Register("EXPLOIT-SPRING-STACKTRACE-001", lineReplaceFixer(springStacktraceFixRe, "${1}never"))

	// EXPLOIT-RAILS-FORCE-SSL-001: re-enable forced HTTPS in a production env
	// file by flipping config.force_ssl = false to true on the flagged line.
	Register("EXPLOIT-RAILS-FORCE-SSL-001", lineReplaceFixer(railsForceSSLFixRe, "${1}true"))

	// EXPLOIT-DJANGO-INSECURE-TRANSPORT-001: re-enable the HTTPS redirect by
	// flipping SECURE_SSL_REDIRECT = False to True. The HSTS variant of this
	// rule (SECURE_HSTS_SECONDS = 0) needs a human-chosen max-age, so only the
	// SSL-redirect line is auto-fixed.
	Register("EXPLOIT-DJANGO-INSECURE-TRANSPORT-001", lineReplaceFixer(djangoSSLRedirectFixRe, "${1}True"))

	// EXPLOIT-ASPNET-DEBUG-001: disable debug builds by flipping
	// <compilation debug="true"> to "false".
	Register("EXPLOIT-ASPNET-DEBUG-001", lineReplaceFixer(aspnetDebugFixRe, "${1}false${2}"))

	// EXPLOIT-ASPNET-CUSTOMERRORS-OFF-001: stop returning full exception detail
	// by flipping <customErrors mode="Off"> to "RemoteOnly".
	Register("EXPLOIT-ASPNET-CUSTOMERRORS-OFF-001", lineReplaceFixer(aspnetCustomErrorsFixRe, "${1}RemoteOnly${2}"))

	// EXPLOIT-ASPNET-TRACE-001: disable trace.axd by flipping
	// <trace enabled="true"> to "false".
	Register("EXPLOIT-ASPNET-TRACE-001", lineReplaceFixer(aspnetTraceFixRe, "${1}false${2}"))

	// EXPLOIT-COOKIE-SECURE-001: re-enable the cookie Secure flag by flipping an
	// explicit Django SESSION_COOKIE_SECURE/CSRF_COOKIE_SECURE = False, or a JS
	// `secure: false` cookie option, back on.
	Register("EXPLOIT-COOKIE-SECURE-001", multiLineReplaceFixer(
		replacePair{cookieSecurePyFixRe, "${1}True"},
		replacePair{cookieSecureJSFixRe, "${1}true"},
	))

	// EXPLOIT-COOKIE-HTTPONLY-001: re-enable the cookie HttpOnly flag by flipping
	// an explicit Django SESSION_COOKIE_HTTPONLY = False, or a JS
	// `httpOnly: false` cookie option, back on.
	Register("EXPLOIT-COOKIE-HTTPONLY-001", multiLineReplaceFixer(
		replacePair{cookieHTTPOnlyPyFixRe, "${1}True"},
		replacePair{cookieHTTPOnlyJSFixRe, "${1}true"},
	))
}
