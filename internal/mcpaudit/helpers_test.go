package mcpaudit

import "testing"

func TestMatchesAny(t *testing.T) {
	kws := []string{"postgres", "vault"}
	if !matchesAny("MyPostgresServer", kws) {
		t.Errorf("expected case-insensitive match for postgres")
	}
	if matchesAny("redis-cache", kws) {
		t.Errorf("did not expect a match")
	}
}

func TestDedupe(t *testing.T) {
	got := dedupe([]string{"a", "b", "a", "c", "b"})
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Errorf("unexpected dedupe result: %v", got)
	}
	if dedupe(nil) != nil {
		t.Errorf("dedupe(nil) should be nil")
	}
}

func TestIsOverbroadPerm(t *testing.T) {
	broad := []string{"Bash(*)", "write(*)", "Dangerously-Skip-Permissions", "bypassPermissions", "mcp__server__tool(*)"}
	for _, p := range broad {
		if !isOverbroadPerm(p) {
			t.Errorf("expected %q to be overbroad", p)
		}
	}
	scoped := []string{"Bash(ls:*)", "Read(src/**)", "mcp__server__specific_tool"}
	for _, p := range scoped {
		if isOverbroadPerm(p) {
			t.Errorf("expected %q to be scoped (not overbroad)", p)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	loop := []string{"http://localhost:3000", "http://127.0.0.1/x", "http://[::1]:8080"}
	for _, u := range loop {
		if !isLoopback(u) {
			t.Errorf("expected %q to be loopback", u)
		}
	}
	if isLoopback("http://api.example.com") {
		t.Errorf("remote host must not be loopback")
	}
}

func TestSevRank(t *testing.T) {
	order := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
	want := []int{4, 3, 2, 1, 0}
	for i, s := range order {
		if got := sevRank(s); got != want[i] {
			t.Errorf("sevRank(%q) = %d, want %d", s, got, want[i])
		}
	}
	// Case-insensitive; unknown ranks 0.
	if sevRank("high") != 3 || sevRank("bogus") != 0 {
		t.Errorf("unexpected sevRank for lowercase/unknown")
	}
}
