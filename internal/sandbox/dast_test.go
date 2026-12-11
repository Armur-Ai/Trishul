package sandbox

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func typesPresent(findings []DASTFinding) map[string]int {
	m := map[string]int{}
	for _, f := range findings {
		m[f.Type]++
	}
	return m
}

func TestRunPassiveChecksInsecure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No security headers; leaks tech; wildcard CORS; insecure cookie.
		w.Header().Set("Server", "nginx/1.0.0")
		w.Header().Set("X-Powered-By", "PHP/8.0")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res, err := RunPassiveChecks(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	counts := typesPresent(res.Findings)
	if counts["missing_header"] < 6 {
		t.Errorf("expected all 6 missing security headers flagged, got %d", counts["missing_header"])
	}
	if counts["info_disclosure"] < 1 {
		t.Error("expected Server header information disclosure finding")
	}
	if counts["cors_misconfiguration"] != 1 {
		t.Errorf("expected 1 wildcard CORS finding, got %d", counts["cors_misconfiguration"])
	}
	// Cookie lacks both HttpOnly and Secure → two insecure_cookie findings.
	if counts["insecure_cookie"] != 2 {
		t.Errorf("expected 2 insecure_cookie findings, got %d", counts["insecure_cookie"])
	}
	if res.TestedPaths != 1 {
		t.Errorf("TestedPaths = %d, want 1", res.TestedPaths)
	}
}

func TestRunPassiveChecksSecure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-XSS-Protection", "1; mode=block")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res, err := RunPassiveChecks(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	counts := typesPresent(res.Findings)
	if counts["missing_header"] != 0 {
		t.Errorf("expected no missing-header findings on hardened server, got %d", counts["missing_header"])
	}
	if counts["cors_misconfiguration"] != 0 {
		t.Errorf("expected no CORS finding, got %d", counts["cors_misconfiguration"])
	}
}

func TestRunPassiveChecksUnreachable(t *testing.T) {
	if _, err := RunPassiveChecks("http://127.0.0.1:0"); err == nil {
		t.Error("expected error for unreachable host")
	}
}

func TestParseNucleiOutput(t *testing.T) {
	out := []byte(`{"info":{"name":"Exposed .git","severity":"high"},"matched-at":"https://x/.git/"}
` + "\n" + `   ` + "\n" +
		`not-json` + "\n" +
		`{"info":{"name":"No severity"},"matched-at":"https://x/y"}` + "\n")

	findings := parseNucleiOutput(out)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (blank and malformed skipped), got %d", len(findings))
	}
	if findings[0].Severity != "HIGH" {
		t.Errorf("severity = %q, want HIGH", findings[0].Severity)
	}
	if findings[0].Message != "Exposed .git" {
		t.Errorf("message = %q", findings[0].Message)
	}
	if !findings[0].Confirmed {
		t.Error("nuclei findings should be marked confirmed")
	}
	// Missing severity falls back to MEDIUM.
	if findings[1].Severity != "MEDIUM" {
		t.Errorf("fallback severity = %q, want MEDIUM", findings[1].Severity)
	}
}

func TestParseNucleiOutputEmpty(t *testing.T) {
	if findings := parseNucleiOutput([]byte("")); len(findings) != 0 {
		t.Errorf("expected no findings for empty output, got %d", len(findings))
	}
}
