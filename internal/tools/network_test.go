package internal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatchesFilePattern(t *testing.T) {
	cases := []struct {
		filename string
		patterns []string
		want     bool
	}{
		{"nginx.conf", []string{"nginx.conf", "*.conf"}, true},
		{"site.conf", []string{"nginx.conf", "*.conf"}, true},
		{"app.yaml", []string{"*.yaml", "*.yml"}, true},
		{"app.json", []string{"*.yaml", "*.yml"}, false},
		{"anything.txt", []string{"*"}, true},
		{".htaccess", []string{"httpd.conf", ".htaccess"}, true},
		{"random", nil, false},
	}
	for _, tc := range cases {
		if got := matchesFilePattern(tc.filename, tc.patterns); got != tc.want {
			t.Errorf("matchesFilePattern(%q, %v) = %v, want %v", tc.filename, tc.patterns, got, tc.want)
		}
	}
}

func TestRunNetworkConfigCheck_DetectsInsecureConfig(t *testing.T) {
	dir := t.TempDir()
	conf := `server {
    ssl off;
    server_tokens on;
    # autoindex on;  (commented out, should be ignored)
}
`
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	out, err := RunNetworkConfigCheck(dir)
	if err != nil {
		t.Fatalf("RunNetworkConfigCheck: %v", err)
	}
	findings, ok := out["network_security"].([]interface{})
	if !ok {
		t.Fatalf("expected network_security slice, got %T", out["network_security"])
	}
	// ssl off (HIGH) + server_tokens on (LOW); the commented autoindex is skipped.
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
}
