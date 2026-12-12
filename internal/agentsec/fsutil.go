package agentsec

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "dist": true, "build": true,
	".next": true, "vendor": true, "target": true, ".venv": true,
}

// memOverlays lets an in-memory scan reuse the dir-based analyzers (which call
// WalkFiles) without touching disk. It maps a synthetic root — a path produced
// for a single in-memory scan and never present on disk — to an fs.FS serving
// the in-memory file tree. The on-disk walk is completely unaffected: a real
// directory is never a key here, so WalkFiles consults the overlay only for a
// synthetic root and otherwise behaves exactly as before.
var memOverlays sync.Map // root string -> fs.FS

// SetMemOverlay registers fsys as the in-memory file source for root and returns
// a cleanup that removes it again. root must be a synthetic path that does not
// exist on disk; callers defer the returned cleanup. It is the seam that lets an
// in-memory single-file rescan (used by internal/autofix's fix validation) run
// the same analyzers that the dir-based scan runs, so a suggested fix can be
// genuinely re-verified against the patched source rather than trusted blindly.
func SetMemOverlay(root string, fsys fs.FS) (cleanup func()) {
	memOverlays.Store(root, fsys)
	return func() { memOverlays.Delete(root) }
}

// WalkFiles invokes fn for each regular file under dir (read-only) whose base
// name + path satisfy match. Noise directories and files larger than 2 MiB are
// skipped. Analyzers should use this rather than redefining their own walk.
//
// If dir has an in-memory overlay registered (see SetMemOverlay), the walk reads
// from that overlay instead of disk, reconstructing each path as dir/<relative>
// so analyzers see identical paths and match/Rel behavior. A plain directory
// (no overlay) takes the unchanged on-disk path.
func WalkFiles(dir string, match func(name, path string) bool, fn func(path string, content []byte)) error {
	if v, ok := memOverlays.Load(dir); ok {
		return walkFilesFS(v.(fs.FS), dir, match, fn)
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !match(d.Name(), path) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		fn(path, b)
		return nil
	})
}

// walkFilesFS mirrors WalkFiles over an in-memory fs.FS rooted at root. The path
// handed to fn is reconstructed as root/<relative> (OS separators) so analyzers
// get exactly the paths — and therefore the same match and Rel results — they
// would from the on-disk walk. The same noise-dir and 2 MiB limits apply.
func walkFilesFS(fsys fs.FS, root string, match func(name, path string) bool, fn func(path string, content []byte)) error {
	return fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != "." && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		full := filepath.Join(root, filepath.FromSlash(p))
		if !match(d.Name(), full) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2<<20 {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil
		}
		fn(full, b)
		return nil
	})
}

// Rel returns path relative to dir (falls back to the original path).
func Rel(dir, path string) string {
	if r, err := filepath.Rel(dir, path); err == nil {
		return r
	}
	return path
}

// SplitLines splits content into lines for line-number reporting.
func SplitLines(content []byte) []string { return strings.Split(string(content), "\n") }
