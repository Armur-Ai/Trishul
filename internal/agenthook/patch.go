package agenthook

import "strings"

// Codex (and OpenCode's patch tool) edit files with the apply_patch envelope:
//
//	*** Begin Patch
//	*** Add File: path/new.go
//	+package main
//	*** Update File: path/old.go
//	*** Move to: path/renamed.go      (optional)
//	@@ optional context header
//	 context line
//	-removed line
//	+added line
//	*** Delete File: path/gone.go
//	*** End Patch
//
// The hook only needs, per touched file, its post-edit path and enough of each
// hunk to reverse it, so the parser is permissive: unknown lines are ignored and
// a malformed patch simply yields fewer (or no) files.

type patchOp int

const (
	patchAdd patchOp = iota
	patchUpdate
	patchDelete
)

// patchHunk is one @@ chunk: the text it replaced and the text it wrote.
type patchHunk struct {
	Old, New string
}

// patchFile is one file touched by a patch.
type patchFile struct {
	Op     patchOp
	Path   string // path as written in the patch header
	MoveTo string // destination for a rename ("" when not moved)
	Hunks  []patchHunk
}

// target is the path the file lives at after the patch is applied.
func (p patchFile) target() string {
	if p.MoveTo != "" {
		return p.MoveTo
	}
	return p.Path
}

// parseApplyPatch extracts the files an apply_patch envelope touches.
func parseApplyPatch(patch string) []patchFile {
	var (
		files  []patchFile
		cur    *patchFile
		oldB   []string
		newB   []string
		inHunk bool
	)
	flushHunk := func() {
		if cur != nil && inHunk && (len(oldB) > 0 || len(newB) > 0) {
			cur.Hunks = append(cur.Hunks, patchHunk{
				Old: strings.Join(oldB, "\n"),
				New: strings.Join(newB, "\n"),
			})
		}
		oldB, newB, inHunk = nil, nil, false
	}
	flushFile := func() {
		flushHunk()
		if cur != nil && cur.Path != "" {
			files = append(files, *cur)
		}
		cur = nil
	}

	for _, line := range strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "*** Add File: "):
			flushFile()
			cur = &patchFile{Op: patchAdd, Path: strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))}
			inHunk = true // added content is one hunk of "+" lines
		case strings.HasPrefix(line, "*** Update File: "):
			flushFile()
			cur = &patchFile{Op: patchUpdate, Path: strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))}
		case strings.HasPrefix(line, "*** Delete File: "):
			flushFile()
			cur = &patchFile{Op: patchDelete, Path: strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: "))}
		case strings.HasPrefix(line, "*** Move to: "):
			if cur != nil {
				cur.MoveTo = strings.TrimSpace(strings.TrimPrefix(line, "*** Move to: "))
			}
		case strings.HasPrefix(line, "*** End Patch"), strings.HasPrefix(line, "*** Begin Patch"):
			flushFile()
		case strings.HasPrefix(line, "*** End of File"):
			// marker only
		case strings.HasPrefix(line, "@@"):
			if cur != nil && cur.Op == patchUpdate {
				flushHunk()
				inHunk = true
			}
		case cur == nil:
			// outside any file section
		case strings.HasPrefix(line, "+"):
			inHunk = true
			newB = append(newB, line[1:])
		case strings.HasPrefix(line, "-"):
			inHunk = true
			oldB = append(oldB, line[1:])
		case strings.HasPrefix(line, " "):
			inHunk = true
			oldB = append(oldB, line[1:])
			newB = append(newB, line[1:])
		case line == "":
			// blank context line (some writers drop the leading space)
			if inHunk && cur.Op == patchUpdate {
				oldB = append(oldB, "")
				newB = append(newB, "")
			}
		}
	}
	flushFile()
	return files
}

// reversePatch derives a file's pre-patch content from its post-patch content.
// An added file had no prior content. For an update, each hunk's new text is
// swapped back for its old text, newest hunk first; when any hunk cannot be
// located (or wrote nothing to anchor on) the pre-state is unknown and the
// caller falls back to the session baseline.
func reversePatch(pf patchFile, post []byte) (pre []byte, havePre bool) {
	switch pf.Op {
	case patchAdd:
		return []byte{}, true
	case patchUpdate:
		if len(pf.Hunks) == 0 {
			return nil, false
		}
		s := string(post)
		for i := len(pf.Hunks) - 1; i >= 0; i-- {
			h := pf.Hunks[i]
			if strings.TrimSpace(h.New) == "" || !strings.Contains(s, h.New) {
				return nil, false
			}
			s = strings.Replace(s, h.New, h.Old, 1)
		}
		return []byte(s), true
	default:
		return nil, false
	}
}
