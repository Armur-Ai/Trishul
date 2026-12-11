package render

import (
	"strings"
	"testing"
)

func TestDocURL(t *testing.T) {
	if got := DocURL("CWE-89"); got != DocBaseURL+"/CWE-89" {
		t.Errorf("unexpected doc URL: %q", got)
	}
}

func TestRedactLine(t *testing.T) {
	// A long token on the line is masked; short words are left intact.
	line := `apiKey := "AKIAIOSFODNN7EXAMPLE1234"`
	got := redactLine(line)
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE1234") {
		t.Errorf("long token should be masked: %q", got)
	}
	if !strings.Contains(got, "apiKey") {
		t.Errorf("short identifiers should be preserved: %q", got)
	}

	// A line with no long token is returned unchanged.
	plain := "x := a + b"
	if redactLine(plain) != plain {
		t.Errorf("plain line should be unchanged, got %q", redactLine(plain))
	}
}

func TestMarkedSnippet_EdgeCases(t *testing.T) {
	src := "line1\nline2\nline3"

	// Radius clamps to the available range and marks the target line.
	snip := MarkedSnippet(src, 2, 5)
	if !strings.Contains(snip, "> 2  line2") {
		t.Errorf("expected target line marked:\n%s", snip)
	}
	if !strings.Contains(snip, "  1  line1") || !strings.Contains(snip, "  3  line3") {
		t.Errorf("expected surrounding lines with clamped radius:\n%s", snip)
	}

	// A line beyond EOF yields an empty snippet (lo > hi).
	if got := MarkedSnippet(src, 99, 1); got != "" {
		t.Errorf("expected empty snippet for out-of-range line, got %q", got)
	}

	// A line past the end of an empty source yields an empty snippet (lo > hi).
	if got := MarkedSnippet("", 5, 2); got != "" {
		t.Errorf("expected empty snippet for empty source, got %q", got)
	}
}
