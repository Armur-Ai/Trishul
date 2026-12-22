# @armurai/trishul

[![npm version](https://img.shields.io/npm/v/@armurai/trishul.svg)](https://www.npmjs.com/package/@armurai/trishul)
[![license: MIT](https://img.shields.io/npm/l/@armurai/trishul.svg)](https://github.com/Armur-Ai/Trishul/blob/main/LICENSE)

**Trishul** is a local-first security scanner for AI-generated code. It scans every file
Claude Code, Codex or OpenCode writes, tells the agent about any new security issue so it
fixes it in the same turn, and checks the pull requests you merge.

## Use it

```bash
npm install -g @armurai/trishul        # installs `trishul` and `trishul-ci`

trishul init claude && trishul mcp setup claude   # Claude Code
trishul init codex                                # Codex (then run /hooks in Codex and trust the hooks)
trishul init opencode                             # OpenCode
```

Scan a folder with `trishul-ci .`, or run the MCP server directly with `npx -y @armurai/trishul mcp`.

Full guide: https://github.com/Armur-Ai/Trishul#-get-started-in-2-minutes

## How it works

The package has no install scripts and no dependencies. The first time you run `trishul`,
(or `trishul-ci`), it downloads that binary for your OS and CPU from the matching
[GitHub release](https://github.com/Armur-Ai/Trishul/releases), checks its SHA-256 against
the checksums shipped inside this package, and caches it in `~/.cache/trishul/<version>/`.
If anything doesn't match, it refuses to run.

Supported: macOS (arm64, x64), Linux (x64, arm64), Windows (x64, arm64).

Prefer no npm? `curl -fsSL https://raw.githubusercontent.com/Armur-Ai/Trishul/main/scripts/install.sh | sh`
