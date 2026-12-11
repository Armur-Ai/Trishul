package agent

import "testing"

func TestParsePRURL(t *testing.T) {
	owner, repo, num, err := parsePRURL("https://github.com/Armur-Ai/Trishul/pull/123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if owner != "Armur-Ai" || repo != "Trishul" || num != 123 {
		t.Errorf("parsed owner=%q repo=%q num=%d", owner, repo, num)
	}
}

func TestParsePRURLTrailingSlash(t *testing.T) {
	owner, repo, num, err := parsePRURL("https://github.com/o/r/pull/7/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if owner != "o" || repo != "r" || num != 7 {
		t.Errorf("parsed owner=%q repo=%q num=%d", owner, repo, num)
	}
}

func TestParsePRURLErrors(t *testing.T) {
	for _, bad := range []string{
		"https://github.com/owner/repo",        // no /pull/n
		"not-a-url",                            // too short
		"https://github.com/owner/repo/tree/x", // no pull segment
	} {
		if _, _, _, err := parsePRURL(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestTruncate(t *testing.T) {
	if truncate("short", 10) != "short" {
		t.Error("short string should be unchanged")
	}
	got := truncate("abcdefghij", 5)
	if got != "abcde..." {
		t.Errorf("truncate = %q, want abcde...", got)
	}
}

func TestCountFindingsSkipsMetadata(t *testing.T) {
	results := map[string]interface{}{
		"status":      "success",
		"error":       "none",
		"scan_errors": []interface{}{map[string]interface{}{"tool": "x"}},
		"security_issues": []interface{}{
			map[string]interface{}{"message": "a"},
			map[string]interface{}{"message": "b"},
		},
	}
	if n := countFindings(results); n != 2 {
		t.Errorf("countFindings = %d, want 2 (metadata keys skipped)", n)
	}
}

func TestCountValue(t *testing.T) {
	if countValue(nil) != 0 {
		t.Error("nil should count 0")
	}
	// Slice of finding maps.
	if n := countValue([]interface{}{
		map[string]interface{}{"m": 1}, map[string]interface{}{"m": 2},
	}); n != 2 {
		t.Errorf("slice of maps = %d, want 2", n)
	}
	// Category map whose values are slices of findings.
	cat := map[string]interface{}{
		"files": []interface{}{map[string]interface{}{"x": 1}},
	}
	if n := countValue(cat); n != 1 {
		t.Errorf("nested category = %d, want 1", n)
	}
	// Leaf finding map (no nested collections) counts as one.
	if n := countValue(map[string]interface{}{"message": "leaf", "severity": "HIGH"}); n != 1 {
		t.Errorf("leaf map = %d, want 1", n)
	}
}

func TestDetermineVerdict(t *testing.T) {
	if v := determineVerdict(&PRReview{NewFindings: 0}, "high"); v != "approve" {
		t.Errorf("no findings -> %q, want approve", v)
	}
	if v := determineVerdict(&PRReview{NewFindings: 3, AttackPaths: 1}, "high"); v != "request_changes" {
		t.Errorf("attack paths -> %q, want request_changes", v)
	}
	if v := determineVerdict(&PRReview{NewFindings: 3, DASTFindings: 1}, "high"); v != "request_changes" {
		t.Errorf("DAST findings -> %q, want request_changes", v)
	}
	if v := determineVerdict(&PRReview{NewFindings: 2}, "high"); v != "comment" {
		t.Errorf("plain new findings -> %q, want comment", v)
	}
}
