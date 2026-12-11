package models

import "testing"

func TestNormalizeCWE(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"canonical", "CWE-89", "CWE-89"},
		{"lowercase", "cwe-89", "CWE-89"},
		{"mixed case", "Cwe-89", "CWE-89"},
		{"bare number", "89", "CWE-89"},
		{"no dash", "CWE89", "CWE-89"},
		{"space separator", "CWE 89", "CWE-89"},
		{"underscore separator", "cwe_89", "CWE-89"},
		{"colon separator", "CWE:89", "CWE-89"},
		{"surrounding whitespace", "  CWE-79  ", "CWE-79"},
		{"tab around", "\tcwe-22\t", "CWE-22"},
		{"empty", "", ""},
		{"whitespace only", "   ", ""},
		{"multi digit", "CWE-1104", "CWE-1104"},
		{"non-numeric preserved", "NOT-A-CWE", "NOT-A-CWE"},
		{"prefix only preserved", "CWE", "CWE"},
		{"prefix with non-digits preserved", "CWE-ABC", "CWE-ABC"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeCWE(tc.in); got != tc.want {
				t.Fatalf("NormalizeCWE(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizeCWEIdempotent(t *testing.T) {
	// Normalizing an already-canonical value must be a no-op.
	for _, in := range []string{"CWE-89", "cwe-89", "89", "CWE89"} {
		once := NormalizeCWE(in)
		twice := NormalizeCWE(once)
		if once != twice {
			t.Fatalf("NormalizeCWE not idempotent for %q: %q then %q", in, once, twice)
		}
	}
}
