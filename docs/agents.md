# Trishul in your coding agent: Claude Code, Codex, OpenCode

Trishul plugs into the agent two ways:

| | What it does | Runs when |
|---|---|---|
| **Guard (hooks / plugin)** | Scans every file the agent edits and feeds *new* high/critical issues straight back to the model, which fixes them in the same turn. Flags dangerous shell commands (pipe-to-shell, secret exfiltration, `rm -rf` outside the workspace) before they run. | Automatically, on every edit and command |
| **MCP server** (`trishul mcp`) | Gives the agent tools: `trishul_scan_path`, `trishul_scan_diff`, `trishul_scan_code`, `trishul_suggest_fix`, `trishul_check_dependency`, `trishul_explain_finding`, `trishul_audit_mcp_config`, … | When the agent (or you) asks for a scan or a fix |

The guard is the automatic scan-fix loop. The MCP server adds on-demand scans of a whole repo or diff, and verified fix suggestions. Install both.

Everything is local: files are only read, never executed, and nothing leaves your machine.

## 1. Install the binary

```bash
curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/.local/bin" sh
trishul version
```

Or download `trishul_<version>_<os>_<arch>` from [Releases](https://github.com/Armur-Ai/Trishul/releases), or build from source: `git clone https://github.com/Armur-Ai/Trishul && cd Trishul/cli && go build -o ~/.local/bin/trishul .`

> `go install github.com/Armur-Ai/Trishul/cli@latest` does **not** work: the CLI module uses a local `replace` directive, which `go install` refuses.

## 2. Wire it into your agent

### Claude Code

```bash
trishul init claude            # hooks in ~/.claude/settings.json
trishul mcp setup claude       # MCP server in ~/.claude.json
```

Or install the plugin (hooks + MCP + `/trishul:scan`, `/trishul:fix`, `/trishul:audit-mcp`):

```
/plugin marketplace add Armur-Ai/Trishul
/plugin install trishul@armur-claude-plugins
```

### Codex

```bash
trishul init codex             # hooks in ~/.codex/hooks.json + MCP in ~/.codex/config.toml
```

Codex requires you to trust new hooks once: start Codex, run **`/hooks`**, and trust the three Trishul entries. Until you do, Codex skips them.

It registers `trishul hook codex` on `PostToolUse` (`apply_patch|Edit|Write`), `PreToolUse` (`Bash`) and `Stop`. Every file an `apply_patch` adds or updates is scanned. Only issues the patch introduced are reported, by reversing the patch hunks to get the pre-edit state. A new issue exits 2, which Codex feeds back to the model.

### OpenCode

```bash
trishul init opencode          # ~/.config/opencode/plugins/trishul.js + MCP in ~/.config/opencode/opencode.json
```

Restart OpenCode. The plugin hooks `tool.execute.after` for `write`, `edit`, `multiedit` and `patch`, and appends new issues to the tool result the model reads. It hooks `tool.execute.before` for `bash` and throws (blocks) when `bash_guard: block`. If your config is `opencode.jsonc`, the installer won't rewrite it. Add this under `"mcp"` yourself:

```json
"trishul": { "type": "local", "command": ["trishul", "mcp"], "enabled": true }
```

Known OpenCode limitation: plugin hooks don't fire for tool calls made inside subagents.

### Per-project instead of per-user

Every `init` command takes `--project`, which writes `.claude/settings.json`, `.codex/` (trusted projects only) or `.opencode/plugins/` + `opencode.json`. Commit those files and everyone who clones the repo gets the guard (they still need the `trishul` binary).

## 3. Tune it (`.trishul.yml` at the repo root)

```yaml
agent_hook:
  block_on: high        # info | low | medium | high | critical — what gets fed back to the agent
  rules_exclude: []     # rule IDs the guard never reports
  bash_guard: warn      # warn | block | off
```

A finding re-reported 3 times in one session is downgraded to a warning, so the agent can't get stuck in a loop. False positives can be silenced in code with `trishul-ignore[RULE-ID]: reason`.

## Reviewing untrusted pull requests with an agent

If you maintain open-source projects, the riskiest moment is checking out a contributor's PR inside your agent. A poisoned `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, MCP config or `postinstall` script can steer the agent. Before you open a PR branch in Claude Code / Codex / OpenCode, scan just what the PR changes:

```bash
gh pr checkout 123
trishul-ci --base origin/main .     # only the findings this PR introduces, incl. AGENT-* supply-chain rules
```

And put the [GitHub Action](ci/github-actions.md) on the repo so every PR, including PRs from forks, gets the same check automatically.
