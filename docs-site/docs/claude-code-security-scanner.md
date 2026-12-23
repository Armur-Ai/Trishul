---
title: "Security scanner for Claude Code"
sidebar_label: "Claude Code"
description: "Make Claude Code check its own code for vulnerabilities. Trishul's hooks scan every file Claude writes and feed new security issues back so Claude fixes them in the same turn. Free, open source, local."
keywords: [claude code security, claude code security scanner, claude code hooks security, claude code vulnerability scan, claude code mcp security, secure ai coding]
---

# Security scanner for Claude Code

Claude Code writes code fast. Trishul makes sure it doesn't write vulnerabilities while it does. After every edit, Trishul scans the changed file, and if the edit introduced a high or critical issue, Claude is told immediately and fixes it before moving on. You don't have to remember to run a scan.

## Set it up

1. Install Trishul ([other options](/docs/)):

   ```bash
   curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/.local/bin" sh
   ```

2. Connect it to Claude Code:

   ```bash
   trishul init claude          # hooks: scan after every edit
   trishul mcp setup claude     # MCP server: scan and fix tools Claude can call
   ```

3. Restart Claude Code. `claude mcp list` should show `trishul ✔ Connected`.

Prefer the plugin? Run this inside Claude Code instead. It adds the same hooks and MCP server, plus `/trishul:scan` and `/trishul:fix`:

```
/plugin marketplace add Armur-Ai/Trishul
/plugin install trishul@armur-claude-plugins
```

## What happens on each edit

Trishul registers Claude Code [hooks](https://code.claude.com/docs/en/hooks):

| Hook | What Trishul does |
|---|---|
| After `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | Scans the file and compares it with the version before the edit. Only issues **this edit** introduced are reported, so existing debt doesn't distract Claude. |
| Before `Bash` | Flags dangerous commands, such as piping a download into a shell, sending secrets to the network, or `rm -rf` outside the project. Warns by default; can block. |
| End of session | Prints a one-line summary of what was checked and caught. |

When an edit introduces an issue at or above your threshold (high by default), the hook exits with code 2. Claude Code shows that message to Claude as feedback, which is what makes Claude fix the code in the same turn.

If the same finding comes back three times in one session, it's downgraded to a warning, so Claude can't get stuck in a loop.

## MCP tools Claude can call

`trishul mcp setup claude` registers Trishul as an MCP server with tools for on-demand work:

- `trishul_scan_path`: scan a file or the whole repository
- `trishul_scan_diff`: scan only what changed against a branch
- `trishul_scan_code`: scan a snippet before it's written
- `trishul_suggest_fix`: propose a fix for a finding
- `trishul_check_dependency`: vet a package before adding it
- `trishul_explain_finding`: explain a finding in plain English
- `trishul_audit_mcp_config`: audit your MCP servers and permissions

Ask Claude things like *"scan this repo with Trishul and fix anything high or critical"*.

## Tune it

Put a `.trishul.yml` in your repository root:

```yaml
agent_hook:
  block_on: high        # info | low | medium | high | critical
  rules_exclude: []     # rule IDs the guard should never report
  bash_guard: warn      # warn | block | off
```

Silence a false positive in code with a reviewed comment: `trishul-ignore[RULE-ID]: reason`.

To set Trishul up for one repository only, so everyone who clones it gets the guard, run `trishul init claude --project` and commit `.claude/settings.json`.

## Reviewing pull requests in Claude Code

If you maintain an open-source project, be careful when you check out a contributor's branch in Claude Code. A pull request can hide instructions in `CLAUDE.md`, an MCP config or an install script that steer the agent. Scan what the PR changes first:

```bash
gh pr checkout 123
trishul-ci --base origin/main .
```

[More on AI agent supply-chain attacks](/docs/mcp-security-scanner/) · [Full agent setup reference](/docs/reference/agents/)
