---
title: "Security scanner for OpenCode"
sidebar_label: "OpenCode"
description: "A security plugin for OpenCode. Trishul scans every file OpenCode writes or patches and adds new vulnerabilities to the tool result so the model fixes them. Free, open source, runs locally."
keywords: [opencode security, opencode plugin, opencode security scanner, opencode vulnerability scan, opencode mcp]
---

# Security scanner for OpenCode

Trishul ships an [OpenCode plugin](https://opencode.ai/docs/en/plugins/) and an MCP server. The plugin scans every file OpenCode writes, edits or patches. When a change introduces a vulnerability, Trishul adds the finding to the tool output the model reads, so the model fixes it right away.

## Set it up

1. Install Trishul ([other options](/docs/)):

   ```bash
   curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/.local/bin" sh
   ```

2. Connect it to OpenCode:

   ```bash
   trishul init opencode
   ```

   This installs the plugin to `~/.config/opencode/plugins/trishul.js` and registers the MCP server in `~/.config/opencode/opencode.json`.

3. Restart OpenCode.

If your config file is `opencode.jsonc`, the installer leaves it alone. Add this under `"mcp"` yourself:

```json
"trishul": { "type": "local", "command": ["trishul", "mcp"], "enabled": true }
```

## What the plugin does

- **After `write`, `edit`, `multiedit` and `patch`:** scans the changed files and appends any new issue to the tool result.
- **Before `bash`:** checks the command. With `bash_guard: block` in `.trishul.yml`, dangerous commands are stopped before they run.

Known limitation: OpenCode doesn't run plugin hooks for tool calls made inside subagents, so edits made by subagents aren't checked automatically. You can still ask the agent to run the `trishul_scan_diff` MCP tool.

For a single repository, run `trishul init opencode --project` and commit `.opencode/plugins/` and `opencode.json`.

[Full agent setup reference](/docs/reference/agents/) · [Claude Code](/docs/claude-code-security-scanner/) · [OpenAI Codex](/docs/codex-security-scanner/)
