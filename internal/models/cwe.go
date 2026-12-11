package models

import "strings"

// NormalizeCWE canonicalizes a raw CWE identifier into the standard
// "CWE-<number>" form so that identifiers produced by different tools compare
// equal. Tools emit CWE ids in many shapes — "CWE-89", "cwe-89", "CWE89",
// "89", or with stray surrounding whitespace — and downstream consumers
// (compliance mapping, attack-path chaining) key off the canonical form.
//
// The rules are:
//
//   - leading/trailing whitespace is trimmed and the value is upper-cased;
//   - an optional "CWE" token and any "-", "_", ":" or space separators that
//     follow it are stripped to isolate the numeric id;
//   - if what remains is a non-empty run of digits, the result is
//     "CWE-<digits>";
//   - otherwise the trimmed, upper-cased input is returned unchanged (so a
//     genuinely malformed value is preserved rather than silently mangled).
//
// An empty or whitespace-only input yields "".
func NormalizeCWE(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ToUpper(s)

	num := strings.TrimPrefix(s, "CWE")
	num = strings.TrimLeft(num, "-_: \t")
	if num != "" && isAllDigits(num) {
		return "CWE-" + num
	}
	return s
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
