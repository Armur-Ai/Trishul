---
title: "MCP and AI agent supply-chain security scanner"
sidebar_label: "AI agent & MCP security"
description: "Detect prompt injection, poisoned CLAUDE.md and .cursorrules files, risky MCP servers, over-broad agent permissions and malicious install hooks before your AI agent acts on them. Audit your own MCP setup with one command."
keywords: [mcp security, mcp security scanner, mcp server audit, ai agent security, prompt injection scanner, claude.md security, cursorrules security, agent supply chain attack, lethal trifecta]
---

# MCP and AI agent supply-chain security scanner

Your coding agent reads the repository, installs dependencies and runs tools. That makes it a target. A pull request can hide an instruction in `CLAUDE.md`, add an MCP server that runs remote code, or slip a `postinstall` script into `package.json`, and the agent may follow it on your machine.

Trishul looks for these attacks without running anything: it treats every file as data, never as instructions.

## What it detects

| Check | Rule IDs | Looks for |
|---|---|---|
| Instruction poisoning | `AGENT-INSTR-*` | Text in `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.windsurfrules` that overrides instructions, impersonates the system, or escalates the agent's role |
| Prompt injection | `AGENT-INJ-*` | Directives smuggled into code comments, READMEs, test fixtures and tool output |
| Execution paths | `AGENT-EXEC-*` | Install hooks, scripts and CI workflows that download and run code, leak secrets or call new hosts |
| MCP server trust | `AGENT-MCP-*` | MCP configs that pull unpinned remote code (`npx -y`, `uvx`, `curl … \| sh`), embed secrets, or register unknown servers |
| Permissions & sandbox | `AGENT-PERM-*` | Allow-all tool permissions, disabled approvals, `--dangerously-*` and `--no-sandbox` flags |
| Hidden content | `AGENT-OBFS-*` | Instructions hidden with base64, hex, zero-width or bidirectional characters |
| Attack chains | `AGENT-CHAIN-001` | An untrusted entry point **and** an action it enables, in the same repo or PR, joined into one critical finding |

A single suspicious string isn't proof. Trishul raises confidence only when it finds a full chain: content the agent will read plus something it can be made to run.

## Audit your own MCP setup

```bash
trishul audit-mcp
```

This reads the MCP configuration of Claude, Cursor, Windsurf, VS Code, Zed, Codex and Gemini on your machine and reports unpinned servers, plaintext tokens, over-broad permissions, insecure remote servers, shadowed tool names, and the "lethal trifecta" (private data + untrusted content + a way to send data out). It runs offline and only reads files.

Use `--path .mcp.json --fail-on high` to check a repository's committed MCP config in CI.

## Vet a package or MCP server before installing it

```bash
trishul check some-mcp-server
trishul check --path ./downloaded-package
```

You get a **safe / caution / risky** verdict covering typosquatting, install scripts and poisoned tool descriptions.

## Check a pull request before your agent opens it

```bash
gh pr checkout 123
trishul-ci --base origin/main .
```

Then put the [GitHub Action](/docs/github-pull-request-security-scan/) on the repository so every PR gets this check automatically.

[Threat model and design](/docs/reference/agent-security/)
