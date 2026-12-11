package tui

import "testing"

func TestCatPriorityOrdering(t *testing.T) {
	// agent_security must outrank the rest; unknown categories go last.
	if catPriority("agent_security") != 0 {
		t.Error("agent_security should be highest priority (0)")
	}
	if catPriority("security_issues") >= catPriority("something_unknown") {
		t.Error("known categories should rank ahead of unknown ones")
	}
}

func TestDistinctCategoriesDedupAndOrder(t *testing.T) {
	items := []ResultItem{
		{Category: "security_issues"},
		{Category: "agent_security"},
		{Category: "security_issues"}, // duplicate
		{Category: "sca"},
	}
	cats := distinctCategories(items)
	if len(cats) != 3 {
		t.Fatalf("expected 3 distinct categories, got %d: %v", len(cats), cats)
	}
	if cats[0] != "agent_security" {
		t.Errorf("agent_security should sort first, got %q", cats[0])
	}
}

func TestUpperOr(t *testing.T) {
	if upperOr("high", "X") != "HIGH" {
		t.Error("should upper-case non-empty input")
	}
	if upperOr("", "FALLBACK") != "FALLBACK" {
		t.Error("empty input should use fallback")
	}
	if upperOr("   ", "FALLBACK") != "FALLBACK" {
		t.Error("whitespace-only input should use fallback")
	}
}

func TestTruncate(t *testing.T) {
	if truncate("abc", 5) != "abc" {
		t.Error("short string unchanged")
	}
	got := truncate("abcdefgh", 4)
	if got != "abc…" {
		t.Errorf("truncate = %q, want abc…", got)
	}
	if truncate("abc", 1) != "a" {
		t.Errorf("n<=1 should hard-cut, got %q", truncate("abc", 1))
	}
}

func TestWrapInlineCollapsesWhitespace(t *testing.T) {
	got := wrapInline("a   b\tc\nd", 100)
	if got != "a b c d" {
		t.Errorf("wrapInline = %q, want collapsed single spaces", got)
	}
	// Width below the floor is raised to 8 before truncation.
	long := wrapInline("abcdefghijklmnop", 2)
	if len([]rune(long)) > 8 {
		t.Errorf("wrapInline should clamp to a minimum width, got %q", long)
	}
}

func TestMax(t *testing.T) {
	if max(3, 7) != 7 || max(7, 3) != 7 || max(4, 4) != 4 {
		t.Error("max returned wrong value")
	}
}

func TestStatusDisplayGlyphs(t *testing.T) {
	// Each known status maps to its glyph; unknown falls back to queued.
	if g, _ := statusDisplay("running"); g != GlyphRunning {
		t.Error("running glyph")
	}
	if g, _ := statusDisplay("completed"); g != GlyphDone {
		t.Error("completed glyph")
	}
	if g, _ := statusDisplay("failed"); g != GlyphFailed {
		t.Error("failed glyph")
	}
	if g, _ := statusDisplay("something"); g != GlyphQueued {
		t.Error("unknown status should fall back to queued glyph")
	}
}
