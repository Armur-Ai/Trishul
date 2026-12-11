package mcpaudit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAll(t *testing.T) {
	dir := t.TempDir()

	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"mcpServers":{"fs":{"command":"npx","args":["mcp-fs"]}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{not valid`), 0o644); err != nil {
		t.Fatal(err)
	}
	toml := filepath.Join(dir, "config.toml") // non-json: skipped silently
	if err := os.WriteFile(toml, []byte(`x = 1`), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.json") // read error

	cfgs, errs := LoadAll([]string{good, bad, toml, missing})

	if len(cfgs) != 1 {
		t.Fatalf("expected 1 parsed config, got %d", len(cfgs))
	}
	if len(cfgs[0].Servers) != 1 || cfgs[0].Servers[0].Name != "fs" {
		t.Errorf("unexpected parsed server: %+v", cfgs[0].Servers)
	}
	// bad.json parse error + missing.json read error = 2 errors; toml skipped.
	if len(errs) != 2 {
		t.Errorf("expected 2 errors (parse + read), got %d: %v", len(errs), errs)
	}
}

func TestLoadAll_NoPaths(t *testing.T) {
	cfgs, errs := LoadAll(nil)
	if len(cfgs) != 0 || len(errs) != 0 {
		t.Errorf("expected empty result for no paths, got %d cfgs, %d errs", len(cfgs), len(errs))
	}
}
