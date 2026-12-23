---
title: "Security scanner for OpenAI Codex"
sidebar_label: "OpenAI Codex"
description: "Add security scanning to the OpenAI Codex CLI. Trishul's Codex hooks scan every apply_patch, report only the vulnerabilities the patch introduced, and Codex fixes them in the same turn."
keywords: [codex security, openai codex security scanner, codex hooks, codex cli vulnerability scan, codex mcp security, apply_patch security]
---

# Security scanner for OpenAI Codex

Trishul plugs into the [OpenAI Codex CLI](https://developers.openai.com/codex/hooks) through hooks and MCP. Every time Codex applies a patch, Trishul scans the files it touched. If the patch introduced a vulnerability, Codex gets the details and fixes it in the same turn.

## Set it up

1. Install Trishul ([other options](/docs/)):

   ```bash
   curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/.local/bin" sh
   ```

2. Connect it to Codex:

   ```bash
   trishul init codex
   ```

   This writes the hooks to `~/.codex/hooks.json` and the MCP server to `~/.codex/config.toml`.

3. **Trust the hooks.** Codex ignores new hooks until you approve them. Start Codex, run `/hooks`, and trust the three Trishul entries.

4. Check the MCP server: `codex mcp list` should list `trishul`.

## What the hooks do

| Codex event | What Trishul does |
|---|---|
| `PostToolUse` on `apply_patch`, `Edit`, `Write` | Scans every file the patch added or updated. Trishul reverses the patch hunks to rebuild the file as it was before, so it reports **only issues the patch introduced**. |
| `PreToolUse` on `Bash` | Flags dangerous shell commands (pipe-to-shell, secret exfiltration, `rm -rf` outside the workspace). |
| `Stop` | Shows a one-line summary, such as "Trishul checked 3 edits, blocked 1 issue". |

When a patch introduces an issue at or above your threshold, the hook exits with code 2 and Codex passes the message to the model, which then fixes the code.

## Tune it

Settings live in `.trishul.yml` at the repository root:

```yaml
agent_hook:
  block_on: high        # what gets sent back to Codex
  rules_exclude: []
  bash_guard: warn      # warn | block | off
```

For a single repository, run `trishul init codex --project`. Codex only loads project-level hooks in projects you've marked as trusted.

[Full agent setup reference](/docs/reference/agents/) · [Use Trishul with Claude Code](/docs/claude-code-security-scanner/) · [OpenCode](/docs/opencode-security-scanner/)
