package cmd

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/Armur-Ai/Trishul/internal/agenthook"
)

// Codex and OpenCode support: the same real-time guard and MCP server that
// Claude Code gets, wired into each agent's own hook / plugin system.
//
//	trishul init codex      hooks (~/.codex/hooks.json) + MCP (~/.codex/config.toml)
//	trishul init opencode   plugin (~/.config/opencode/plugins/trishul.js) + MCP
//	trishul hook codex      the Codex hook handler (also used by the OpenCode plugin)

const codexHookCommand = "trishul hook codex"

//go:embed assets/opencode-trishul.js
var openCodePlugin []byte

var hookCodexCmd = &cobra.Command{
	Use:   "codex",
	Short: "Codex hook: guard an agent's apply_patch edits and shell commands in real time",
	Long: `Reads one Codex hook event from stdin. PostToolUse on apply_patch scans every
file the patch added or updated and reports only the issues the patch
introduced; PreToolUse on Bash flags dangerous commands; Stop reports a session
tally as a JSON systemMessage. A new high/critical issue exits 2 with the reason
on stderr, which Codex feeds back to the model. Hermetic: files are only read.

Install with:  trishul init codex`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		os.Exit(agenthook.Run(os.Stdin, os.Stdout, os.Stderr, agenthook.Options{Agent: agenthook.AgentCodex}))
	},
}

var initCodexCmd = &cobra.Command{
	Use:   "codex",
	Short: "Install the Trishul guard and MCP server into OpenAI Codex",
	Long: `Adds Trishul's hooks to Codex so every apply_patch edit is scanned the moment
it lands (new high/critical issues are fed back so the agent fixes them in the
same turn) and dangerous shell commands are flagged before they run. Also
registers the Trishul MCP server. Idempotent; writes .bak backups.

  trishul init codex            # ~/.codex/hooks.json + ~/.codex/config.toml
  trishul init codex --project  # .codex/hooks.json + .codex/config.toml (trusted projects)

Codex asks you to review new hooks once: run /hooks in Codex and trust them.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		project, _ := cmd.Flags().GetBool("project")
		noMCP, _ := cmd.Flags().GetBool("no-mcp")
		dir := codexDir(project)
		action, err := installHookEntries(filepath.Join(dir, "hooks.json"), codexHookCommand, []hookEvent{
			{"PostToolUse", "apply_patch|Edit|Write"},
			{"PreToolUse", "Bash"},
			{"Stop", ""},
		}, map[string]any{"timeout": 60, "statusMessage": "Trishul security check"})
		if err != nil {
			return err
		}
		fmt.Println(color.GreenString("%s %s", action, filepath.Join(dir, "hooks.json")))
		if !noMCP {
			path := filepath.Join(dir, "config.toml")
			a, err := upsertCodexMCP(path)
			if err != nil {
				return err
			}
			fmt.Println(color.GreenString("%s %s (MCP server)", a, path))
		}
		fmt.Println("Next: open Codex, run /hooks, and trust the Trishul hooks.")
		return nil
	},
}

var initOpenCodeCmd = &cobra.Command{
	Use:   "opencode",
	Short: "Install the Trishul guard plugin and MCP server into OpenCode",
	Long: `Installs a small OpenCode plugin that scans every file the agent edits
(write/edit/multiedit/patch) and appends new high/critical issues to the tool
result so the model fixes them in the same turn, and flags dangerous bash
commands before they run. Also registers the Trishul MCP server.

  trishul init opencode            # ~/.config/opencode/{plugins/trishul.js,opencode.json}
  trishul init opencode --project  # .opencode/plugins/trishul.js + opencode.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		project, _ := cmd.Flags().GetBool("project")
		noMCP, _ := cmd.Flags().GetBool("no-mcp")
		pluginDir, cfgPath := openCodePaths(project)
		pluginPath := filepath.Join(pluginDir, "trishul.js")
		action, err := writeIfChanged(pluginPath, openCodePlugin)
		if err != nil {
			return err
		}
		fmt.Println(color.GreenString("%s %s", action, pluginPath))
		if !noMCP {
			a, err := upsertOpenCodeMCP(cfgPath, false)
			if err != nil {
				return err
			}
			fmt.Println(color.GreenString("%s %s (MCP server)", a, cfgPath))
		}
		fmt.Println("Restart OpenCode to load the plugin.")
		return nil
	},
}

func codexDir(project bool) string {
	if project {
		return ".codex"
	}
	if h := os.Getenv("CODEX_HOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".codex")
}

func openCodePaths(project bool) (pluginDir, configPath string) {
	if project {
		return filepath.Join(".opencode", "plugins"), "opencode.json"
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, "opencode")
	return filepath.Join(dir, "plugins"), filepath.Join(dir, "opencode.json")
}

// hookEvent is one hook registration: an event and its tool matcher ("" = all).
type hookEvent struct{ event, matcher string }

// installHookEntries idempotently merges command into a Claude-Code-style
// hooks file ({"hooks": {Event: [{matcher, hooks: [{type, command}]}]}}), the
// format Codex's hooks.json shares. extra is merged into each handler.
func installHookEntries(path, command string, events []hookEvent, extra map[string]any) (string, error) {
	root, err := readJSONObject(path)
	if err != nil {
		return "", err
	}
	hooks, _ := root["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	changed := false
	for _, e := range events {
		list, _ := hooks[e.event].([]any)
		if commandPresent(list, command) {
			continue
		}
		handler := map[string]any{"type": "command", "command": command}
		for k, v := range extra {
			handler[k] = v
		}
		entry := map[string]any{"hooks": []any{handler}}
		if e.matcher != "" {
			entry["matcher"] = e.matcher
		}
		hooks[e.event] = append(list, entry)
		changed = true
	}
	if !changed {
		return "unchanged", nil
	}
	root["hooks"] = hooks
	if err := writeJSONObject(path, root); err != nil {
		return "", err
	}
	return "installed", nil
}

func commandPresent(list []any, command string) bool {
	for _, item := range list {
		m, _ := item.(map[string]any)
		inner, _ := m["hooks"].([]any)
		for _, h := range inner {
			if hm, ok := h.(map[string]any); ok && hm["command"] == command {
				return true
			}
		}
	}
	return false
}

const codexMCPHeader = "[mcp_servers.trishul]"

// upsertCodexMCP adds the Trishul stdio server to a Codex config.toml. The
// file is edited textually (append / remove one table) so comments and the
// user's formatting survive.
func upsertCodexMCP(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	s := string(b)
	if codexTableStart(s) >= 0 {
		return "unchanged", nil
	}
	block := codexMCPHeader + "\ncommand = \"trishul\"\nargs = [\"mcp\"]\n"
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	if s != "" {
		s += "\n"
	}
	if err := writeWithBackup(path, []byte(s+block)); err != nil {
		return "", err
	}
	return "added", nil
}

// removeCodexMCP deletes the [mcp_servers.trishul] table (and its sub-tables).
func removeCodexMCP(path string) (string, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "not present", nil
	} else if err != nil {
		return "", err
	}
	lines := strings.Split(string(b), "\n")
	var out []string
	skipping, found := false, false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			skipping = t == codexMCPHeader || strings.HasPrefix(t, "[mcp_servers.trishul.")
			found = found || skipping
		}
		if !skipping {
			out = append(out, l)
		}
	}
	if !found {
		return "not present", nil
	}
	if err := writeWithBackup(path, []byte(strings.Join(out, "\n"))); err != nil {
		return "", err
	}
	return "removed", nil
}

func codexTableStart(s string) int {
	for i, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) == codexMCPHeader {
			return i
		}
	}
	return -1
}

// upsertOpenCodeMCP registers (or removes) the Trishul server under "mcp" in an
// opencode.json, keeping every other key.
func upsertOpenCodeMCP(path string, uninstall bool) (string, error) {
	if strings.HasSuffix(path, ".json") {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if _, err := os.Stat(path + "c"); err == nil {
				return "", fmt.Errorf("%sc exists (JSONC); add this under \"mcp\" by hand: \"trishul\": {\"type\": \"local\", \"command\": [\"trishul\", \"mcp\"]}", path)
			}
		}
	}
	root, err := readJSONObject(path)
	if err != nil {
		return "", err
	}
	servers, _ := root["mcp"].(map[string]any)
	if uninstall {
		if _, ok := servers["trishul"]; !ok {
			return "not present", nil
		}
		delete(servers, "trishul")
		root["mcp"] = servers
		return "removed", writeJSONObject(path, root)
	}
	if servers == nil {
		servers = map[string]any{}
	}
	entry := map[string]any{"type": "local", "command": []any{"trishul", "mcp"}, "enabled": true}
	if existing, ok := servers["trishul"]; ok && jsonEqual(existing, entry) {
		return "unchanged", nil
	}
	_, had := servers["trishul"]
	servers["trishul"] = entry
	root["mcp"] = servers
	if _, ok := root["$schema"]; !ok {
		root["$schema"] = "https://opencode.ai/config.json"
	}
	if err := writeJSONObject(path, root); err != nil {
		return "", err
	}
	if had {
		return "updated", nil
	}
	return "added", nil
}

func writeWithBackup(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = os.WriteFile(path+".bak", b, 0o644)
	}
	return os.WriteFile(path, data, 0o644)
}

func writeIfChanged(path string, data []byte) (string, error) {
	b, err := os.ReadFile(path)
	if err == nil && string(b) == string(data) {
		return "unchanged", nil
	}
	action := "installed"
	if err == nil {
		action = "updated"
	}
	return action, writeWithBackup(path, data)
}

func init() {
	hookCmd.AddCommand(hookCodexCmd)
	for _, c := range []*cobra.Command{initCodexCmd, initOpenCodeCmd} {
		c.Flags().Bool("project", false, "write project-level config instead of user-level")
		c.Flags().Bool("no-mcp", false, "install only the guard, not the MCP server")
		initCmd.AddCommand(c)
	}
}
