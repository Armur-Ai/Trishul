---
slug: /
title: "Get started with Trishul in 2 minutes"
sidebar_label: "Get started"
description: "Install Trishul, the open-source security scanner for AI-generated code, and connect it to Claude Code, OpenAI Codex, OpenCode or GitHub pull requests in two minutes."
keywords: [install trishul, security scanner setup, claude code security, codex security, opencode security, github action security scan]
---

# Get started with Trishul in 2 minutes

Trishul is a free, open-source security scanner for code written by AI agents. It checks every file your agent writes, and when an edit adds a vulnerability, the agent hears about it right away and fixes it in the same turn. It also reviews pull requests, including PRs from forks. Everything runs on your machine; your code is never uploaded.

## 1. Install

```bash
curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | TRISHUL_INSTALL_DIR="$HOME/.local/bin" sh
```

This works on macOS and Linux and needs no sudo, Homebrew, Go or Docker. It installs two commands, `trishul` and `trishul-ci`, and verifies their checksums.

Other ways to install:

- **npm** (any OS with Node 16+): `npm install -g @armurai/trishul`
- **Windows:** use npm, or download the `windows_amd64` zips from [GitHub Releases](https://github.com/Armur-Ai/Trishul/releases/latest).

If your shell says `trishul: command not found`, add the install folder to your PATH and open a new terminal:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc    # or ~/.bashrc
trishul version
```

## 2. Connect your agent

| You use | Run | Then |
|---|---|---|
| **Claude Code** | `trishul init claude && trishul mcp setup claude` | Restart Claude Code. [Details](/docs/claude-code-security-scanner/) |
| **OpenAI Codex** | `trishul init codex` | In Codex, run `/hooks` and trust the three Trishul hooks. [Details](/docs/codex-security-scanner/) |
| **OpenCode** | `trishul init opencode` | Restart OpenCode. [Details](/docs/opencode-security-scanner/) |
| **GitHub pull requests** | `trishul init github --pr` (inside the repo) | Merge the PR it opens. [Details](/docs/github-pull-request-security-scan/) |
| **GitLab, CircleCI, Jenkins** | see [CI security scanning](/docs/ci-security-scanning/) | |
| **No agent, just scan** | `trishul-ci .` | |

Add `--project` to any `trishul init` command to set it up for one repository only, in config files your team can commit.

## 3. See it catch something

Ask your agent:

> Create `app.js`: an Express server with a `/ping` route that runs `ping -c 1 <host>` with `child_process.exec`, taking `host` from the query string.

As soon as the file is written, the agent receives:

```text
Trishul: this edit introduced 1 security issue at or above "high".

  [CRITICAL] EXPLOIT-NODE-CMDI-001  app.js:5
    why: OS command injection — request input reaches child_process

The edit was saved. Fix it now with a follow-up edit, or, if it is a false positive,
add a reviewed inline suppression (e.g. trishul-ignore[RULE-ID]: reason).
```

The agent then rewrites the route so user input never reaches a shell.

## What next

- [What Trishul finds in AI-generated code](/docs/ai-generated-code-security/)
- [AI agent and MCP supply-chain attacks](/docs/mcp-security-scanner/)
- [Tune the guard with `.trishul.yml`](/docs/reference/trishul-yml/)
- [FAQ](/docs/faq/)
