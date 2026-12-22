package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodexMCPUpsertAndRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	orig := "# my config\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"x\"\n"
	if err := os.WriteFile(path, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	if a, err := upsertCodexMCP(path); err != nil || a != "added" {
		t.Fatalf("add: %v %v", a, err)
	}
	if a, _ := upsertCodexMCP(path); a != "unchanged" {
		t.Fatalf("second add should be unchanged, got %s", a)
	}
	b, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(b), orig) || !strings.Contains(string(b), "[mcp_servers.trishul]\ncommand = \"trishul\"\nargs = [\"mcp\"]\n") {
		t.Fatalf("unexpected config:\n%s", b)
	}
	if a, err := removeCodexMCP(path); err != nil || a != "removed" {
		t.Fatalf("remove: %v %v", a, err)
	}
	b, _ = os.ReadFile(path)
	if strings.Contains(string(b), "trishul") || !strings.Contains(string(b), "[mcp_servers.other]") {
		t.Fatalf("remove must keep other servers:\n%s", b)
	}
}

func TestOpenCodeMCPUpsert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "opencode.json")
	os.WriteFile(path, []byte(`{"theme":"dark","mcp":{"other":{"type":"local","command":["x"]}}}`), 0o644)
	if a, err := upsertOpenCodeMCP(path, false); err != nil || a != "added" {
		t.Fatalf("add: %v %v", a, err)
	}
	if a, _ := upsertOpenCodeMCP(path, false); a != "unchanged" {
		t.Fatalf("want unchanged, got %s", a)
	}
	root, _ := readJSONObject(path)
	mcp := root["mcp"].(map[string]any)
	if _, ok := mcp["other"]; !ok || root["theme"] != "dark" {
		t.Fatalf("lost existing keys: %v", root)
	}
	tr := mcp["trishul"].(map[string]any)
	if tr["type"] != "local" {
		t.Fatalf("entry: %v", tr)
	}
	if a, _ := upsertOpenCodeMCP(path, true); a != "removed" {
		t.Fatalf("want removed, got %s", a)
	}
}

func TestOpenCodeRefusesToClobberJSONC(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "opencode.jsonc"), []byte("// c\n{}"), 0o644)
	if _, err := upsertOpenCodeMCP(filepath.Join(dir, "opencode.json"), false); err == nil {
		t.Fatal("expected an error when only opencode.jsonc exists")
	}
}

func TestInstallCodexHooksIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	events := []hookEvent{{"PostToolUse", "apply_patch|Edit|Write"}, {"PreToolUse", "Bash"}, {"Stop", ""}}
	if a, err := installHookEntries(path, codexHookCommand, events, map[string]any{"timeout": 60}); err != nil || a != "installed" {
		t.Fatalf("%v %v", a, err)
	}
	if a, _ := installHookEntries(path, codexHookCommand, events, nil); a != "unchanged" {
		t.Fatalf("want unchanged, got %s", a)
	}
	root, _ := readJSONObject(path)
	post := root["hooks"].(map[string]any)["PostToolUse"].([]any)[0].(map[string]any)
	if post["matcher"] != "apply_patch|Edit|Write" {
		t.Fatalf("matcher: %v", post)
	}
}

func TestOpenCodePluginEmbedded(t *testing.T) {
	s := string(openCodePlugin)
	for _, want := range []string{"tool.execute.after", "tool.execute.before", `["hook", "codex"]`, "export const TrishulGuard"} {
		if !strings.Contains(s, want) {
			t.Errorf("plugin missing %q", want)
		}
	}
}
