package intel

import (
	"strings"
	"testing"
)

func TestEPSSRiskMultiplier(t *testing.T) {
	cases := []struct {
		epss float64
		want float64
	}{
		{0.0, 1.0},
		{0.05, 1.0},
		{0.1, 1.0}, // boundary: not > 0.1
		{0.11, 1.2},
		{0.5, 1.2}, // boundary: not > 0.5
		{0.51, 1.5},
		{0.99, 1.5},
	}
	for _, tc := range cases {
		if got := EPSSRiskMultiplier(tc.epss); got != tc.want {
			t.Errorf("EPSSRiskMultiplier(%.2f) = %.1f, want %.1f", tc.epss, got, tc.want)
		}
	}
}

func TestFormatEPSS(t *testing.T) {
	cases := []struct {
		epss     float64
		contains string
	}{
		{0.80, "HIGH"},
		{0.30, "moderate"},
		{0.02, "low"},
	}
	for _, tc := range cases {
		out := FormatEPSS(EPSSScore{EPSS: tc.epss})
		if !strings.Contains(out, tc.contains) {
			t.Errorf("FormatEPSS(%.2f) = %q, want to contain %q", tc.epss, out, tc.contains)
		}
		if !strings.Contains(out, "EPSS") {
			t.Errorf("FormatEPSS output missing EPSS prefix: %q", out)
		}
	}
}

func TestParseEPSSResponse(t *testing.T) {
	body := []byte(`{"data":[
		{"cve":"CVE-2021-44228","epss":"0.975430","percentile":"0.999990"},
		{"cve":"CVE-2020-0001","epss":"0.001200","percentile":"0.100000"}
	]}`)
	scores, err := parseEPSSResponse(body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(scores) != 2 {
		t.Fatalf("expected 2 scores, got %d", len(scores))
	}
	log4shell, ok := scores["CVE-2021-44228"]
	if !ok {
		t.Fatal("missing Log4Shell CVE")
	}
	if log4shell.EPSS < 0.97 || log4shell.EPSS > 0.98 {
		t.Errorf("EPSS = %f, want ~0.9754", log4shell.EPSS)
	}
	if log4shell.Percentile < 0.99 {
		t.Errorf("percentile = %f, want ~0.99999", log4shell.Percentile)
	}
}

func TestParseEPSSResponseInvalid(t *testing.T) {
	if _, err := parseEPSSResponse([]byte("not json")); err == nil {
		t.Error("expected error for invalid JSON")
	}
}
