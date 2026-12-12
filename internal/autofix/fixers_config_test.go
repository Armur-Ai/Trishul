package autofix

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/findings"
)

func TestLineReplaceFixer_OutOfRangeAndNoMatch(t *testing.T) {
	fx := lineReplaceFixer(regexp.MustCompile(`foo`), "bar")

	// line 0 (unknown) -> no fix
	if _, ok := fx(findings.Finding{Location: findings.Location{StartLine: 0}}, "foo\n"); ok {
		t.Error("unknown line should yield no fix")
	}
	// line past EOF -> no fix
	if _, ok := fx(findings.Finding{Location: findings.Location{StartLine: 9}}, "foo\n"); ok {
		t.Error("out-of-range line should yield no fix")
	}
	// pattern absent on the flagged line -> no fix
	if _, ok := fx(findings.Finding{Location: findings.Location{StartLine: 1}}, "baz\n"); ok {
		t.Error("absent pattern should yield no fix")
	}
}

func TestLineReplaceFixer_OnlyTouchesFlaggedLine(t *testing.T) {
	fx := lineReplaceFixer(regexp.MustCompile(`foo`), "bar")
	src := "foo\nfoo\nfoo\n"
	p, ok := fx(findings.Finding{Location: findings.Location{Path: "f", StartLine: 2}}, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	if p.StartLine != 2 || p.EndLine != 2 || p.Replacement != "bar" {
		t.Fatalf("patch should be the single flagged line: %+v", p)
	}
	patched, err := p.Apply(src)
	if err != nil {
		t.Fatal(err)
	}
	if patched != "foo\nbar\nfoo\n" {
		t.Errorf("only line 2 should change, got %q", patched)
	}
}

func TestFixJinjaAutoescape(t *testing.T) {
	src := "import jinja2\nenv = jinja2.Environment(autoescape=False)\n"
	f := findings.Finding{
		RuleID:   "EXPLOIT-PY-JINJA-AUTOESCAPE-001",
		Location: findings.Location{Path: "app.py", StartLine: 2},
	}
	p, ok := FixFor(f, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, err := p.Apply(src)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(patched, "autoescape=True") {
		t.Errorf("autoescape not flipped to True:\n%s", patched)
	}
	if strings.Contains(patched, "autoescape=False") {
		t.Errorf("False literal still present:\n%s", patched)
	}
	// import line untouched
	if !strings.Contains(patched, "import jinja2") {
		t.Errorf("unrelated line changed:\n%s", patched)
	}
}

func TestFixWordPressDebug(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"wp_debug", `define('WP_DEBUG', true);`},
		{"wp_debug_display", `define( "WP_DEBUG_DISPLAY" , true );`},
		{"uppercase_true", `define('WP_DEBUG', TRUE);`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "<?php\n" + tc.line + "\n"
			f := findings.Finding{
				RuleID:   "EXPLOIT-WORDPRESS-DEBUG-001",
				Location: findings.Location{Path: "wp-config.php", StartLine: 2},
			}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, err := p.Apply(src)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(patched), ", true") {
				t.Errorf("true literal still present:\n%s", patched)
			}
			if !strings.Contains(patched, "false") {
				t.Errorf("false not written:\n%s", patched)
			}
		})
	}
}

func TestFixWordPressDebug_OtherConstantNotTouched(t *testing.T) {
	// A define for a different constant must not be rewritten.
	src := "<?php\ndefine('OTHER_FLAG', true);\n"
	if _, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-WORDPRESS-DEBUG-001", Location: findings.Location{StartLine: 2}}, src); ok {
		t.Error("unrelated define should not be fixed")
	}
}

func TestFixLaravelDebug(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{"plain", "APP_DEBUG=true", "APP_DEBUG=false"},
		{"export_spaces", "export APP_DEBUG = true", "export APP_DEBUG = false"},
		{"double_quoted", `APP_DEBUG="true"`, `APP_DEBUG="false"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "APP_NAME=demo\n" + tc.line + "\n"
			f := findings.Finding{
				RuleID:   "EXPLOIT-LARAVEL-DEBUG-001",
				Location: findings.Location{Path: ".env", StartLine: 2},
			}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, err := p.Apply(src)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(patched, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, patched)
			}
			// unrelated line untouched
			if !strings.Contains(patched, "APP_NAME=demo") {
				t.Errorf("unrelated line changed:\n%s", patched)
			}
		})
	}
}

func TestFixLaravelDebug_NonBooleanNotTouched(t *testing.T) {
	// A non-true value is left for a human (the detector flags 1/on/yes too).
	src := "APP_DEBUG=1\n"
	if _, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-LARAVEL-DEBUG-001", Location: findings.Location{StartLine: 1}}, src); ok {
		t.Error("non-literal-true value should not be auto-fixed")
	}
}

func TestFixDjangoDebug(t *testing.T) {
	src := "ALLOWED_HOSTS = ['example.com']\nDEBUG = True\n"
	f := findings.Finding{
		RuleID:   "EXPLOIT-DJANGO-DEBUG-001",
		Location: findings.Location{Path: "settings.py", StartLine: 2},
	}
	p, ok := FixFor(f, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, _ := p.Apply(src)
	if !strings.Contains(patched, "DEBUG = False") {
		t.Errorf("DEBUG not flipped to False:\n%s", patched)
	}
	if strings.Contains(patched, "DEBUG = True") {
		t.Errorf("True still present:\n%s", patched)
	}
	if !strings.Contains(patched, "ALLOWED_HOSTS = ['example.com']") {
		t.Errorf("unrelated line changed:\n%s", patched)
	}
}

func TestFixFlaskDebug(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{"run_kwarg", "app.run(debug=True)", "app.run(debug=False)"},
		{"run_kwarg_more_args", "app.run(host='0.0.0.0', debug=True, port=5000)", "debug=False"},
		{"attr", "app.debug = True", "app.debug = False"},
		{"config", "app.config['DEBUG'] = True", "app.config['DEBUG'] = False"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "import flask\n" + tc.line + "\n"
			f := findings.Finding{
				RuleID:   "EXPLOIT-FLASK-DEBUG-001",
				Location: findings.Location{Path: "app.py", StartLine: 2},
			}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, _ := p.Apply(src)
			if !strings.Contains(patched, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, patched)
			}
			if strings.Contains(patched, "=True") || strings.Contains(patched, "= True") {
				t.Errorf("True literal still present:\n%s", patched)
			}
		})
	}
}

func TestFixSpringH2Console(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"properties", "spring.h2.console.enabled=true"},
		{"properties_spaces", "spring.h2.console.enabled = true"},
		{"yaml_inline", "spring.h2.console.enabled: true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "server.port=8080\n" + tc.line + "\n"
			f := findings.Finding{
				RuleID:   "EXPLOIT-SPRING-H2-CONSOLE-001",
				Location: findings.Location{Path: "application.properties", StartLine: 2},
			}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, _ := p.Apply(src)
			if !strings.Contains(strings.ToLower(patched), "false") {
				t.Errorf("not flipped to false:\n%s", patched)
			}
			if !strings.Contains(patched, "server.port=8080") {
				t.Errorf("unrelated line changed:\n%s", patched)
			}
		})
	}
}

func TestFixSpringStacktrace(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"properties", "server.error.include-stacktrace=always"},
		{"properties_spaces", "server.error.include-stacktrace = always"},
		{"yaml_inline", "include-stacktrace: always"},
		{"uppercase", "server.error.include-stacktrace=ALWAYS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "server.port=8080\n" + tc.line + "\n"
			f := findings.Finding{
				RuleID:   "EXPLOIT-SPRING-STACKTRACE-001",
				Location: findings.Location{Path: "application.properties", StartLine: 2},
			}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, _ := p.Apply(src)
			if strings.Contains(strings.ToLower(patched), "always") {
				t.Errorf("always still present:\n%s", patched)
			}
			if !strings.Contains(patched, "never") {
				t.Errorf("never not written:\n%s", patched)
			}
			if !strings.Contains(patched, "server.port=8080") {
				t.Errorf("unrelated line changed:\n%s", patched)
			}
		})
	}
}

func TestFixSpringStacktrace_OtherValueNotTouched(t *testing.T) {
	// on-param / never are already safe — nothing to fix.
	src := "server.error.include-stacktrace=on-param\n"
	if _, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-SPRING-STACKTRACE-001", Location: findings.Location{StartLine: 1}}, src); ok {
		t.Error("non-always value should not be auto-fixed")
	}
}

func TestFixRailsForceSSL(t *testing.T) {
	src := "Rails.application.configure do\n  config.force_ssl = false\nend\n"
	f := findings.Finding{
		RuleID:   "EXPLOIT-RAILS-FORCE-SSL-001",
		Location: findings.Location{Path: "config/environments/production.rb", StartLine: 2},
	}
	p, ok := FixFor(f, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, _ := p.Apply(src)
	if !strings.Contains(patched, "config.force_ssl = true") {
		t.Errorf("not flipped to true:\n%s", patched)
	}
	if strings.Contains(patched, "config.force_ssl = false") {
		t.Errorf("false still present:\n%s", patched)
	}
	if !strings.Contains(patched, "Rails.application.configure do") {
		t.Errorf("unrelated line changed:\n%s", patched)
	}
}

func TestFixRailsForceSSL_AlreadyTrueNotTouched(t *testing.T) {
	src := "config.force_ssl = true\n"
	if _, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-RAILS-FORCE-SSL-001", Location: findings.Location{StartLine: 1}}, src); ok {
		t.Error("already-true should not be fixed")
	}
}

func TestFixDjangoSSLRedirect(t *testing.T) {
	src := "DEBUG = False\nSECURE_SSL_REDIRECT = False\n"
	f := findings.Finding{
		RuleID:   "EXPLOIT-DJANGO-INSECURE-TRANSPORT-001",
		Location: findings.Location{Path: "settings/production.py", StartLine: 2},
	}
	p, ok := FixFor(f, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, _ := p.Apply(src)
	if !strings.Contains(patched, "SECURE_SSL_REDIRECT = True") {
		t.Errorf("not flipped to True:\n%s", patched)
	}
	if strings.Contains(patched, "SECURE_SSL_REDIRECT = False") {
		t.Errorf("False still present:\n%s", patched)
	}
	if !strings.Contains(patched, "DEBUG = False") {
		t.Errorf("unrelated line changed:\n%s", patched)
	}
}

func TestFixDjangoSSLRedirect_HSTSNotTouched(t *testing.T) {
	// The HSTS variant of the same rule needs a human-chosen max-age.
	src := "SECURE_HSTS_SECONDS = 0\n"
	if _, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-DJANGO-INSECURE-TRANSPORT-001", Location: findings.Location{StartLine: 1}}, src); ok {
		t.Error("HSTS line should not be auto-fixed")
	}
}

func TestFixASPNetDebug(t *testing.T) {
	src := "<configuration>\n  <system.web>\n    <compilation debug=\"true\" targetFramework=\"4.8\" />\n  </system.web>\n</configuration>\n"
	f := findings.Finding{RuleID: "EXPLOIT-ASPNET-DEBUG-001", Location: findings.Location{Path: "web.config", StartLine: 3}}
	p, ok := FixFor(f, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, _ := p.Apply(src)
	if !strings.Contains(patched, `debug="false"`) {
		t.Errorf("debug not flipped to false:\n%s", patched)
	}
	if strings.Contains(patched, `debug="true"`) {
		t.Errorf("true still present:\n%s", patched)
	}
	// unrelated attribute preserved
	if !strings.Contains(patched, `targetFramework="4.8"`) {
		t.Errorf("unrelated attribute changed:\n%s", patched)
	}
}

func TestFixASPNetCustomErrors(t *testing.T) {
	src := "<system.web>\n  <customErrors mode=\"Off\" />\n</system.web>\n"
	f := findings.Finding{RuleID: "EXPLOIT-ASPNET-CUSTOMERRORS-OFF-001", Location: findings.Location{Path: "web.config", StartLine: 2}}
	p, ok := FixFor(f, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, _ := p.Apply(src)
	if !strings.Contains(patched, `mode="RemoteOnly"`) {
		t.Errorf("mode not set to RemoteOnly:\n%s", patched)
	}
	if strings.Contains(patched, `mode="Off"`) {
		t.Errorf("Off still present:\n%s", patched)
	}
}

func TestFixASPNetTrace(t *testing.T) {
	src := "<system.web>\n  <trace enabled=\"true\" requestLimit=\"40\" />\n</system.web>\n"
	f := findings.Finding{RuleID: "EXPLOIT-ASPNET-TRACE-001", Location: findings.Location{Path: "web.config", StartLine: 2}}
	p, ok := FixFor(f, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, _ := p.Apply(src)
	if !strings.Contains(patched, `enabled="false"`) {
		t.Errorf("trace not disabled:\n%s", patched)
	}
	if !strings.Contains(patched, `requestLimit="40"`) {
		t.Errorf("unrelated attribute changed:\n%s", patched)
	}
}

func TestFixASPNet_WrongElementNotTouched(t *testing.T) {
	// debug="true" on a non-<compilation> element must not be flipped by the
	// compilation-debug fixer.
	src := "<trace enabled=\"true\" />\n"
	if _, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-ASPNET-DEBUG-001", Location: findings.Location{StartLine: 1}}, src); ok {
		t.Error("compilation-debug fixer should not touch a <trace> line")
	}
}

func TestMultiLineReplaceFixer_OutOfRangeAndFirstMatchWins(t *testing.T) {
	fx := multiLineReplaceFixer(
		replacePair{regexp.MustCompile(`foo`), "AAA"},
		replacePair{regexp.MustCompile(`bar`), "BBB"},
	)
	// line 0 / past EOF -> no fix
	if _, ok := fx(findings.Finding{Location: findings.Location{StartLine: 0}}, "foo\n"); ok {
		t.Error("unknown line should yield no fix")
	}
	if _, ok := fx(findings.Finding{Location: findings.Location{StartLine: 9}}, "foo\n"); ok {
		t.Error("out-of-range line should yield no fix")
	}
	// neither pattern present -> no fix
	if _, ok := fx(findings.Finding{Location: findings.Location{StartLine: 1}}, "baz\n"); ok {
		t.Error("absent patterns should yield no fix")
	}
	// first matching pair wins
	p, ok := fx(findings.Finding{Location: findings.Location{StartLine: 1}}, "foo bar\n")
	if !ok || p.Replacement != "AAA bar" {
		t.Fatalf("first pair should win: %+v ok=%v", p, ok)
	}
}

func TestFixCookieSecure(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{"django_session", "SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True"},
		{"django_csrf", "CSRF_COOKIE_SECURE=False", "CSRF_COOKIE_SECURE=True"},
		{"js_option", "  secure: false,", "  secure: true,"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "x\n" + tc.line + "\n"
			f := findings.Finding{RuleID: "EXPLOIT-COOKIE-SECURE-001", Location: findings.Location{Path: "f", StartLine: 2}}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, _ := p.Apply(src)
			if !strings.Contains(patched, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, patched)
			}
		})
	}
}

func TestFixCookieHTTPOnly(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{"django", "SESSION_COOKIE_HTTPONLY = False", "SESSION_COOKIE_HTTPONLY = True"},
		{"js_option", "httpOnly: false", "httpOnly: true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "x\n" + tc.line + "\n"
			f := findings.Finding{RuleID: "EXPLOIT-COOKIE-HTTPONLY-001", Location: findings.Location{Path: "f", StartLine: 2}}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, _ := p.Apply(src)
			if !strings.Contains(patched, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, patched)
			}
		})
	}
}

func TestFixCookieSecure_InsecureSubstringNotTouched(t *testing.T) {
	// `insecure: false` contains the substring "secure: false" but is not a
	// cookie Secure flag; the word boundary must keep the fixer off it.
	src := "insecure: false\n"
	if _, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-COOKIE-SECURE-001", Location: findings.Location{StartLine: 1}}, src); ok {
		t.Error("`insecure: false` should not be fixed as a cookie Secure flag")
	}
}

func TestFixJinjaAutoescape_PreservesSpacing(t *testing.T) {
	src := "Environment( autoescape = False )\n"
	p, ok := FixFor(findings.Finding{RuleID: "EXPLOIT-PY-JINJA-AUTOESCAPE-001", Location: findings.Location{StartLine: 1}}, src)
	if !ok {
		t.Fatal("expected a fix")
	}
	patched, _ := p.Apply(src)
	if !strings.Contains(patched, "autoescape = True") {
		t.Errorf("spacing not preserved: %q", patched)
	}
}
