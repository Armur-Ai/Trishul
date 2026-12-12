package agentsec

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestWalkFiles_SkipsNoiseAndReads(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "node_modules", "x.md"), []byte("ignored"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte("line1\nline2"), 0o644)

	var seen []string
	_ = WalkFiles(dir, func(name, _ string) bool { return name == "CLAUDE.md" }, func(p string, c []byte) {
		seen = append(seen, Rel(dir, p))
		if len(SplitLines(c)) != 2 {
			t.Errorf("expected 2 lines, got %d", len(SplitLines(c)))
		}
	})
	if len(seen) != 1 || seen[0] != "CLAUDE.md" {
		t.Errorf("WalkFiles should read CLAUDE.md and skip node_modules; got %v", seen)
	}
}

func TestWalkFiles_MemOverlay_RoutesToMemory(t *testing.T) {
	// A synthetic root that does not exist on disk; the overlay serves it.
	root := filepath.Join(string(filepath.Separator)+"trishul-memscan-test", "config")
	mem := fstest.MapFS{
		"settings.py":                    {Data: []byte("DEBUG = True\nX = 1")},
		"node_modules/dep.py":            {Data: []byte("DEBUG = True")},
		filepath.ToSlash("sub/other.py"): {Data: []byte("DEBUG = True")},
	}
	cleanup := SetMemOverlay(root, mem)
	defer cleanup()

	var seen []string
	err := WalkFiles(root, func(name, _ string) bool { return name == "settings.py" || name == "other.py" }, func(p string, c []byte) {
		seen = append(seen, Rel(root, p))
		if len(c) == 0 {
			t.Errorf("content empty for %s", p)
		}
	})
	if err != nil {
		t.Fatalf("WalkFiles over overlay: %v", err)
	}
	// Paths are reconstructed as root/<relative>, node_modules is skipped.
	want := map[string]bool{"settings.py": false, filepath.FromSlash("sub/other.py"): false}
	for _, s := range seen {
		if _, ok := want[s]; !ok {
			t.Errorf("unexpected path %q (node_modules should be skipped)", s)
		}
		want[s] = true
	}
	for p, got := range want {
		if !got {
			t.Errorf("expected to visit %q", p)
		}
	}
}

func TestWalkFiles_MemOverlay_Cleanup_FallsBackToDisk(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "real.py"), []byte("DEBUG = True"), 0o644)
	cleanup := SetMemOverlay(root, fstest.MapFS{"ghost.py": {Data: []byte("x")}})

	var seen []string
	collect := func(p string, _ []byte) { seen = append(seen, Rel(root, p)) }
	_ = WalkFiles(root, func(string, string) bool { return true }, collect)
	if len(seen) != 1 || seen[0] != "ghost.py" {
		t.Fatalf("overlay active: want [ghost.py], got %v", seen)
	}

	cleanup()
	seen = nil
	_ = WalkFiles(root, func(string, string) bool { return true }, collect)
	if len(seen) != 1 || seen[0] != "real.py" {
		t.Fatalf("after cleanup should walk disk: want [real.py], got %v", seen)
	}
}
