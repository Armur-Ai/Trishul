// Package memscan provides an additive, opt-in in-memory single-file rescan: it
// evaluates one file's in-memory source bytes through the built-in analyzers and
// returns the rule hits for that one file, without writing to disk and without
// changing the behavior of the dir-based scanners.
//
// It exists so autofix fix-validation (ValidateFix) can genuinely re-verify a
// suggested fix — re-scan the patched source and confirm the flagged rule no
// longer fires — rather than trusting the fixer blindly. It reuses the existing
// rule-evaluation cores, never forking rule logic:
//
//   - the exploitability analyzers (which produce every EXPLOIT-* fixable rule)
//     are replayed over an in-memory filesystem through the agentsec.WalkFiles
//     overlay seam, so the exact same per-file detectors run as on disk; and
//   - the Supabase RLS analyzer (SUPABASE-RLS-001) is replayed on the single SQL
//     file through tools.ScanSQLContent, which shares the dir scanner's core.
package memscan

import (
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing/fstest"

	"github.com/Armur-Ai/Trishul/internal/agentsec"
	"github.com/Armur-Ai/Trishul/internal/autofix"
	"github.com/Armur-Ai/Trishul/internal/exploitability"
	tools "github.com/Armur-Ai/Trishul/internal/tools"
)

// memScanSeq makes each scan's synthetic overlay root unique, so concurrent
// validations never share an overlay key. It is not part of any finding output,
// so results stay deterministic.
var memScanSeq uint64

// RuleHits scans a single in-memory file (identified by name, with source bytes
// content) and returns the rule hits it produces, as autofix.Hit values ready to
// use as an autofix.RescanFunc result. It never reads or writes the filesystem.
//
// name is the file's logical path; its extension and directory drive which
// analyzers apply, exactly as on disk (e.g. a Django settings .py, a Laravel
// .env, an ASP.NET web.config, or a Supabase .sql migration). Determinism: the
// same (name, content) always yields the same hits.
func RuleHits(name string, content []byte) []autofix.Hit {
	var hits []autofix.Hit
	hits = append(hits, exploitHits(name, content)...)
	if strings.EqualFold(filepath.Ext(name), ".sql") {
		hits = append(hits, supabaseHits(name, string(content))...)
	}
	return hits
}

// exploitHits replays the exploitability analyzers over an in-memory filesystem
// holding just this one file, via the WalkFiles overlay seam, and returns their
// findings as hits. The synthetic root never exists on disk, so no real scan is
// affected and nothing is written.
func exploitHits(name string, content []byte) []autofix.Hit {
	rel := filepath.ToSlash(filepath.Clean(name))
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" || rel == "." {
		rel = "file"
	}
	n := atomic.AddUint64(&memScanSeq, 1)
	root := filepath.Join(string(filepath.Separator)+"trishul-memscan", relSeq(n))

	cleanup := agentsec.SetMemOverlay(root, fstest.MapFS{rel: {Data: content}})
	defer cleanup()

	fs, err := exploitability.AnalyzePath(root)
	if err != nil {
		return nil
	}
	hits := make([]autofix.Hit, 0, len(fs))
	for _, f := range fs {
		hits = append(hits, autofix.Hit{RuleID: f.CheckID, Line: f.Line})
	}
	return hits
}

// supabaseHits replays the Supabase RLS analyzer on the single SQL file.
func supabaseHits(name, content string) []autofix.Hit {
	fs := tools.ScanSQLContent(name, content)
	hits := make([]autofix.Hit, 0, len(fs))
	for _, f := range fs {
		id, _ := f["check_id"].(string)
		line, _ := f["line"].(int)
		if id != "" {
			hits = append(hits, autofix.Hit{RuleID: id, Line: line})
		}
	}
	return hits
}

// relSeq renders the per-scan counter as a path segment.
func relSeq(n uint64) string {
	var b [20]byte
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
