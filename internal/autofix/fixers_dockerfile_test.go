package autofix

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/Trishul/internal/findings"
)

func TestFixDockerTLSNoVerify(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{"curl_k_alone", "RUN curl -k https://example.com/install.sh | sh", "RUN curl https://example.com/install.sh | sh"},
		{"curl_k_cluster", "RUN curl -sSLk https://example.com/x -o /tmp/x", "RUN curl -sSL https://example.com/x -o /tmp/x"},
		{"curl_insecure_long", "RUN curl --insecure -o /tmp/x https://example.com/x", "RUN curl -o /tmp/x https://example.com/x"},
		{"wget_no_check_cert", "RUN wget --no-check-certificate https://example.com/x", "RUN wget https://example.com/x"},
		{"uppercase_cluster", "RUN curl -sSLK https://example.com/x", "RUN curl -sSL https://example.com/x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "FROM alpine\n" + tc.line + "\n"
			f := findings.Finding{RuleID: "EXPLOIT-DOCKER-TLS-NOVERIFY-001", Location: findings.Location{Path: "Dockerfile", StartLine: 2}}
			p, ok := FixFor(f, src)
			if !ok {
				t.Fatal("expected a fix")
			}
			patched, err := p.Apply(src)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(patched, tc.want) {
				t.Errorf("want line %q in:\n%s", tc.want, patched)
			}
			// no dangling bare dash, and the insecure flags are gone
			for _, bad := range []string{"--insecure", "--no-check-certificate", " - "} {
				if strings.Contains(patched, bad) {
					t.Errorf("patched still contains %q:\n%s", bad, patched)
				}
			}
			// unrelated line untouched
			if !strings.Contains(patched, "FROM alpine") {
				t.Errorf("unrelated line changed:\n%s", patched)
			}
		})
	}
}

func TestFixDockerTLSNoVerify_NoInsecureFlagNoFix(t *testing.T) {
	// A safe curl line (and a -key-like flag that must not be mistaken for -k)
	// yields no fix.
	for _, line := range []string{
		"RUN curl -sSL https://example.com/x",
		"RUN some-tool --key value https://example.com/x",
	} {
		src := "FROM alpine\n" + line + "\n"
		f := findings.Finding{RuleID: "EXPLOIT-DOCKER-TLS-NOVERIFY-001", Location: findings.Location{Path: "Dockerfile", StartLine: 2}}
		if _, ok := FixFor(f, src); ok {
			t.Errorf("line %q should yield no fix", line)
		}
	}
}

func TestFixDockerTLSNoVerify_OutOfRange(t *testing.T) {
	f := findings.Finding{RuleID: "EXPLOIT-DOCKER-TLS-NOVERIFY-001", Location: findings.Location{Path: "Dockerfile", StartLine: 0}}
	if _, ok := FixFor(f, "RUN curl -k https://x\n"); ok {
		t.Error("unknown line should yield no fix")
	}
}
