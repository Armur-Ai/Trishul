package agenthook

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseApplyPatch(t *testing.T) {
	patch := strings.Join([]string{
		"*** Begin Patch",
		"*** Add File: a/new.go",
		"+package a",
		"+// FINDING_HIGH",
		"*** Update File: b/old.go",
		"*** Move to: b/renamed.go",
		"@@ func main() {",
		" keep",
		"-gone",
		"+added",
		"@@",
		"-x",
		"+y",
		"*** Delete File: c/dead.go",
		"*** End Patch",
	}, "\n")
	files := parseApplyPatch(patch)
	if len(files) != 3 {
		t.Fatalf("want 3 files, got %d: %+v", len(files), files)
	}
	if files[0].Op != patchAdd || files[0].Path != "a/new.go" {
		t.Errorf("add: %+v", files[0])
	}
	up := files[1]
	if up.Op != patchUpdate || up.target() != "b/renamed.go" || len(up.Hunks) != 2 {
		t.Fatalf("update: %+v", up)
	}
	if up.Hunks[0].Old != "keep\ngone" || up.Hunks[0].New != "keep\nadded" {
		t.Errorf("hunk0: %+v", up.Hunks[0])
	}
	if files[2].Op != patchDelete {
		t.Errorf("delete: %+v", files[2])
	}
}

func TestReversePatch(t *testing.T) {
	pf := patchFile{Op: patchUpdate, Hunks: []patchHunk{{Old: "a\nb", New: "a\nB"}}}
	pre, ok := reversePatch(pf, []byte("x\na\nB\ny"))
	if !ok || string(pre) != "x\na\nb\ny" {
		t.Fatalf("got %q ok=%v", pre, ok)
	}
	if _, ok := reversePatch(pf, []byte("unrelated")); ok {
		t.Fatal("unlocatable hunk must not reconstruct")
	}
	if pre, ok := reversePatch(patchFile{Op: patchAdd}, []byte("z")); !ok || len(pre) != 0 {
		t.Fatal("added file has empty pre-state")
	}
}

func codexCall(t *testing.T) *hookCall {
	h := newHookCall(t)
	h.opts.Agent = AgentCodex
	return h
}

func applyPatchPayload(patch string) map[string]any {
	return map[string]any{
		"hook_event_name": "PostToolUse",
		"tool_name":       "apply_patch",
		"tool_input":      map[string]any{"command": patch},
	}
}

func TestCodexApplyPatchBlocksNewFinding(t *testing.T) {
	h := codexCall(t)
	h.writeFile("app.go", "package app\n// FINDING_HIGH\n")
	code, _, stderr := h.run(applyPatchPayload("*** Begin Patch\n*** Add File: app.go\n+package app\n+// FINDING_HIGH\n*** End Patch"))
	if code != exitBlock || !strings.Contains(stderr, "TEST-HIGH") {
		t.Fatalf("want block, got %d %q", code, stderr)
	}
}

func TestCodexApplyPatchIgnoresPreexistingFinding(t *testing.T) {
	h := codexCall(t)
	// The FINDING_HIGH line was already there; the patch only touched "b".
	h.writeFile("app.go", "package app\n// FINDING_HIGH\nB\n")
	code, _, stderr := h.run(applyPatchPayload("*** Begin Patch\n*** Update File: app.go\n@@\n-b\n+B\n*** End Patch"))
	if code != exitOK {
		t.Fatalf("pre-existing finding must not block: %d %q", code, stderr)
	}
}

func TestCodexApplyPatchUpdateIntroducesFinding(t *testing.T) {
	h := codexCall(t)
	h.writeFile("app.go", "package app\n// FINDING_HIGH\n")
	code, _, _ := h.run(applyPatchPayload("*** Begin Patch\n*** Update File: app.go\n@@\n package app\n-// ok\n+// FINDING_HIGH\n*** End Patch"))
	if code != exitBlock {
		t.Fatalf("want block, got %d", code)
	}
}

func TestCodexBashGuard(t *testing.T) {
	h := codexCall(t)
	h.writeFile(".trishul.yml", "agent_hook:\n  bash_guard: block\n")
	code, _, stderr := h.run(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "DANGER now"},
	})
	if code != exitBlock || !strings.Contains(stderr, "TEST-BASH") {
		t.Fatalf("want bash block, got %d %q", code, stderr)
	}
}

func TestCodexStopEmitsJSONSystemMessage(t *testing.T) {
	h := codexCall(t)
	h.writeFile("app.go", "package app\n")
	h.run(applyPatchPayload("*** Begin Patch\n*** Add File: app.go\n+package app\n*** End Patch"))
	code, stdout, _ := h.run(map[string]any{"hook_event_name": "Stop", "stop_hook_active": false})
	if code != exitOK {
		t.Fatalf("stop exit %d", code)
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("Codex Stop stdout must be JSON, got %q", stdout)
	}
	if !strings.Contains(out["systemMessage"], "Trishul checked 1 edit") {
		t.Fatalf("systemMessage: %q", out["systemMessage"])
	}
	// SessionEnd prints nothing for Codex.
	if _, stdout, _ := h.run(map[string]any{"hook_event_name": "SessionEnd"}); stdout != "" {
		t.Fatalf("SessionEnd stdout must be empty, got %q", stdout)
	}
}

func TestOpenCodePatchTextField(t *testing.T) {
	h := codexCall(t)
	h.writeFile("x.go", "package x\n// FINDING_HIGH\n")
	code, _, _ := h.run(map[string]any{
		"hook_event_name": "PostToolUse",
		"tool_name":       "patch",
		"tool_input":      map[string]any{"patchText": "*** Begin Patch\n*** Add File: x.go\n+package x\n+// FINDING_HIGH\n*** End Patch"},
	})
	if code != exitBlock {
		t.Fatalf("want block, got %d", code)
	}
}
